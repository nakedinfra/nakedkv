------------------------------------------------------------------------------
--  NakedKV_Dynamic_Runtime — Live High-RAM Bridge Body                     --
------------------------------------------------------------------------------
with System.Storage_Elements; use System.Storage_Elements;
with NakedKV_HW_Ext;          use NakedKV_HW_Ext;
with NakedKV_Chunk_Slab;      use NakedKV_Chunk_Slab;
with NakedKV_Dynamic_Tenants; use NakedKV_Dynamic_Tenants;
with NakedKV_Dynamic_KV;      use NakedKV_Dynamic_KV;
with NakedKV_Replication;     use NakedKV_Replication;

package body NakedKV_Dynamic_Runtime is

   --  High-RAM placement relative to Get_TCB_Arena_Base (0 B static .bss):
   --    Dyn_Tenants : Base - 272 MiB .. Base - 240 MiB ( 32 MiB reserved)
   --    Net_Ctx     : Base - 208 MiB .. Base -  80 MiB (128 MiB)
   --    App_Conns   : Base -  80 MiB .. Base           ( 80 MiB)
   --    TCB_Arena   : Base           .. Base + 128 MiB (128 MiB)
   --    App_Buf_Pool: Base + 128 MiB .. Base + 176 MiB ( 48 MiB)
   --    Dyn_KV      : Base + 176 MiB .. Base + 288 MiB (112 MiB reserved)
   Dyn_Tenants_Phys  : constant Unsigned_64 := Get_TCB_Arena_Base - 16#1100_0000#;
   Dyn_Tenants_Bytes : constant Unsigned_64 := 16#0200_0000#; -- 32 MiB
   Dyn_KV_Phys       : constant Unsigned_64 := Get_TCB_Arena_Base + 16#0B00_0000#;
   Dyn_KV_Bytes      : constant Unsigned_64 := 16#0700_0000#; -- 112 MiB

   Dyn_Tenants : Dynamic_Tenant_Registry
     with Address => To_Address (Integer_Address (Dyn_Tenants_Phys));
   pragma Import (Ada, Dyn_Tenants);

   Dyn_KV : Dynamic_KV_Store
     with Address => To_Address (Integer_Address (Dyn_KV_Phys));
   pragma Import (Ada, Dyn_KV);

   Ready_Flag     : Boolean := False;
   --  Disabled until Dyn_KV natively integrates placement (-MOVED), migration
   --  (-TRYAGAIN / EXPORTKEY), and billing (METRICS). Keeps all SET/GET/DEL
   --  traffic on the SPARK-verified Execute_Command path.
   Fast_Path_Enabled : Boolean := False;
   Tenant_Handles : array (Tenant_ID) of Slab_Handle := (others => Null_Handle);

   procedure Init_Dynamic_Runtime (Success : out Boolean) is
      Map_OK : Boolean := False;
   begin
      Ready_Flag := False;
      Success    := False;
      Tenant_Handles := (others => Null_Handle);

      Map_TCB_Arena (Dyn_Tenants_Phys, Dyn_Tenants_Bytes, Map_OK);
      if not Map_OK then
         return;
      end if;

      Map_TCB_Arena (Dyn_KV_Phys, Dyn_KV_Bytes, Map_OK);
      if not Map_OK then
         return;
      end if;

      Init_Registry (Dyn_Tenants, Max_RAM_B => Dyn_Tenants_Bytes);
      Init_Store    (Dyn_KV,      Max_RAM_B => Dyn_KV_Bytes);

      Ready_Flag := True;
      Success    := True;
   end Init_Dynamic_Runtime;

   procedure Register_Dynamic_Tenant
     (Tenant         : Tenant_ID;
      Quota_Slots    : Natural;
      Max_Conns      : Natural;
      Rate_Burst     : Unsigned_64;
      Refill_Per_Sec : Unsigned_64;
      Now_Ms         : Unsigned_64;
      Ok             : out Boolean)
   is
      H : Slab_Handle := Null_Handle;
   begin
      Ok := False;
      if not Ready_Flag then
         return;
      end if;
      Provision_Tenant
        (R              => Dyn_Tenants,
         Quota_Slots    => Quota_Slots,
         Max_Conns      => Max_Conns,
         Rate_Burst     => Rate_Burst,
         Refill_Per_Sec => Refill_Per_Sec,
         Now_Ms         => Now_Ms,
         Handle         => H,
         Ok             => Ok);
      if Ok then
         Tenant_Handles (Tenant) := H;
      end if;
   end Register_Dynamic_Tenant;

   procedure Try_Execute_Dynamic_KV
     (Inst      : in out NakedKV_Instance;
      Sess      : Session_Context;
      Cmd       : Parsed_Command;
      Now_Ticks : Tick_Type;
      Resp      : out Encoded_Response;
      Handled   : out Boolean)
   is
      Verb    : constant Resp_Arg := Cmd.Args (1);
      Is_Set  : constant Boolean  := (Cmd.Argc = 3) and then Arg_Equals_Upper (Verb, "SET");
      Is_Get  : constant Boolean  := (Cmd.Argc = 2) and then Arg_Equals_Upper (Verb, "GET");
      Is_Del  : constant Boolean  := (Cmd.Argc = 2) and then Arg_Equals_Upper (Verb, "DEL");
      Is_Write : constant Boolean := Is_Set or else Is_Del;
      Auth_St : Op_Status;
      Allowed : Boolean := False;
   begin
      Handled := False;
      if not Fast_Path_Enabled
        or else not Ready_Flag
        or else Sess.In_Multi
        or else not (Is_Set or else Is_Get or else Is_Del)
      then
         return;
      end if;

      --  Only handle bounded keys/values in the fast dynamic slab path.
      if Cmd.Args (2).Len not in 1 .. Max_Key_Len then
         return;
      end if;
      if Is_Set and then Cmd.Args (3).Len > Max_Val_Len then
         return;
      end if;

      --  Verify authentication, tenant status, epoch, cred gen, and role.
      Auth_St := Authorize_Customer_Request
        (Inst.Auth, Inst.Tenants, Sess, Is_Write, False, Now_Ticks);
      if Auth_St /= Status_OK then
         case Auth_St is
            when Status_Unauthenticated =>
               Encode_Error ("NOAUTH Authentication required", Resp);
            when Status_Forbidden_Role =>
               Encode_Error ("NOPERM insufficient role for command", Resp);
            when Status_Tenant_Inactive =>
               Encode_Error ("ERR Tenant is inactive", Resp);
            when Status_Stale_Epoch =>
               Encode_Error ("ERR Stale tenant epoch; re-authenticate", Resp);
            when Status_Rate_Limited =>
               Encode_Error ("ERR Tenant rate limit exceeded", Resp);
            when others =>
               Encode_Error ("ERR Authorization failed", Resp);
         end case;
         Handled := True;
         return;
      end if;

      --  Enforce replication role & fencing token before fast-path writes.
      if Is_Write and then not Can_Accept_Client_Write (Inst.Repl) then
         Encode_Error
           ("READONLY You can't write against a read only replica or fenced primary",
            Resp);
         Handled := True;
         return;
      end if;

      declare
         T : constant Tenant_ID   := Sess.Tenant;
         H : constant Slab_Handle := Tenant_Handles (T);
         K : constant Key_Type    := Make_Key (Cmd.Args (2).Bytes (1 .. Cmd.Args (2).Len));
      begin
         --  Lazy O(1) rate limiting via dynamic tenant slab.
         if Is_Valid_Tenant (Dyn_Tenants, H) then
            Check_And_Consume_Rate
              (Dyn_Tenants, H, Unsigned_64 (Now_Ticks), 1, Allowed);
            if not Allowed then
               Encode_Error ("ERR Tenant rate limit exceeded", Resp);
               Handled := True;
               return;
            end if;
         end if;

         if Is_Set then
            declare
               V       : constant Value_Type :=
                 (if Cmd.Args (3).Len > 0
                  then Make_Value (Cmd.Args (3).Bytes (1 .. Cmd.Args (3).Len))
                  else Empty_Value);
               Created : Boolean := False;
               Ok      : Boolean := False;
            begin
               Put (Dyn_KV, T, K, V, Created, Ok);
               if not Ok then
                  Encode_Error ("ERR Dynamic KV slab full", Resp);
               else
                  if Created and then Is_Valid_Tenant (Dyn_Tenants, H) then
                     Charge_KV_Slot (Dyn_Tenants, H, Allowed);
                  end if;
                  Append_Primary_Log
                    (Inst.Repl, T, ROp_Set, K, V, No_Expiration);
                  Encode_Simple_String ("OK", Resp);
               end if;
               Handled := True;
            end;
         elsif Is_Get then
            declare
               V     : Value_Type := Empty_Value;
               Found : Boolean    := False;
            begin
               Get (Dyn_KV, T, K, V, Found);
               if Found then
                  Encode_Bulk_Value (V, Resp);
                  Handled := True;
               end if;
               --  If not found in dynamic slab, fall through to static engine
               --  so keys written by MSET/INCR/SET-EX remain visible to GET.
            end;
         elsif Is_Del then
            declare
               Deleted : Boolean := False;
            begin
               Del (Dyn_KV, T, K, Deleted);
               if Deleted then
                  if Is_Valid_Tenant (Dyn_Tenants, H) then
                     Release_KV_Slot (Dyn_Tenants, H);
                  end if;
                  Append_Primary_Log
                    (Inst.Repl, T, ROp_Del, K, Empty_Value, No_Expiration);
                  Encode_Integer (1, Resp);
                  Handled := True;
               end if;
               --  If not in dynamic slab, fall through to static engine DEL.
            end;
         end if;
      end;
   end Try_Execute_Dynamic_KV;

   function Dyn_Runtime_Ready return Boolean is (Ready_Flag);

   function Dyn_Active_Tenants return Natural is
     (if Ready_Flag then Active_Tenant_Count (Dyn_Tenants) else 0);

   function Dyn_Max_Tenants return Natural is
     (if Ready_Flag then Dyn_Tenants.Slab.Max_Chunks_OK * Slots_Per_Chunk else 0);

   function Dyn_Tenant_Chunks return Natural is
     (if Ready_Flag then Allocated_Tenant_Chunks (Dyn_Tenants) else 0);

   function Dyn_Used_Keys return Natural is
     (if Ready_Flag then Used_Keys (Dyn_KV) else 0);

   function Dyn_Max_Keys return Natural is
     (if Ready_Flag then Dyn_KV.Slab.Max_Chunks_OK * Slots_Per_Chunk else 0);

   function Dyn_KV_Chunks return Natural is
     (if Ready_Flag then Allocated_KV_Chunks (Dyn_KV) else 0);

   function Dyn_KV_Alloc_Bytes return Unsigned_64 is
     (if Ready_Flag then Allocated_KV_Bytes (Dyn_KV) else 0);

   function Dyn_KV_Avail_Bytes return Unsigned_64 is
     (if Ready_Flag then Available_KV_Bytes (Dyn_KV) else 0);

   function Dyn_KV_Active_Bytes return Unsigned_64 is
     (if Ready_Flag then Active_Bytes (Dyn_KV.Slab) else 0);

end NakedKV_Dynamic_Runtime;
