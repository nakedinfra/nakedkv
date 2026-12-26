with System.Storage_Elements; use System.Storage_Elements;
with NakedCore;
with NakedCore.Boot;
with NakedCore.CPU;
with NakedCore.Networking;
with NakedCore.Networking.TCP;
with NakedCore.Networking.Stack;
with NakedKV_Tenancy;  use NakedKV_Tenancy;
with NakedKV_Auth;     use NakedKV_Auth;
with NakedKV_Sharding; use NakedKV_Sharding;
with NakedKV_RESP;     use NakedKV_RESP;
with NakedKV_NIC;       use NakedKV_NIC;
with NakedKV_RSS;       use NakedKV_RSS;
with NakedKV_TCB_Arena;       use NakedKV_TCB_Arena;
with NakedKV_Dynamic_Runtime; use NakedKV_Dynamic_Runtime;

package body NakedKV_Bare_Net is

   package NC    renames NakedCore;
   package NCNet renames NakedCore.Networking;
   package NCTCP renames NakedCore.Networking.TCP;
   package NCStk renames NakedCore.Networking.Stack;

   --  High-RAM layout (relocatable around Get_TCB_Arena_Base, fits < 512 MiB):
   --    Net_Ctx      : Base - 208 MiB .. Base -  80 MiB (128 MiB: 1M TCP + 2M hash)
   --    App_Conns    : Base -  80 MiB .. Base           ( 80 MiB: 1M decoupled conns)
   --    TCB_Arena    : Base           .. Base + 128 MiB (128 MiB on >=8 GiB RAM)
   --    App_Buf_Pool : Base + 128 MiB .. Base + 176 MiB ( 48 MiB: 2,048 x 24 KiB)
   Net_Ctx_Arena_Phys   : constant Unsigned_64 := Get_TCB_Arena_Base - 16#0D00_0000#;
   App_Conns_Arena_Phys : constant Unsigned_64 := Get_TCB_Arena_Base - 16#0500_0000#;
   Net_Arena_Map_Bytes  : constant Unsigned_64 := 16#0D00_0000#; -- 208 MiB
   App_Buf_Arena_Phys   : constant Unsigned_64 := Get_TCB_Arena_Base + 16#0800_0000#;
   App_Buf_Map_Bytes    : constant Unsigned_64 := 16#0300_0000#; -- 48 MiB

   Net_Ctx         : NCStk.Network_Context
     with Address => To_Address (Integer_Address (Net_Ctx_Arena_Phys));
   pragma Import (Ada, Net_Ctx);

   Global_RSS      : RSS_Context;
   Our_Ident_Seed  : Bytes_32_Array := (others => 0);
   Entropy_Counter : Unsigned_64    := 1;

   App_Buf_Pool_Size    : constant := 2_048;
   App_Sess_Pool_Size   : constant := 256;
   Max_App_Rx_Stream    : constant := 8_192;
   Max_App_Tx_Pending   : constant := 16_384;
   Max_Frames_Per_Poll  : constant := 64;

   subtype App_Buf_Slot_ID  is Natural  range 0 .. App_Buf_Pool_Size;
   subtype App_Buf_Index    is Positive range 1 .. App_Buf_Pool_Size;
   subtype App_Sess_Slot_ID is Natural  range 0 .. App_Sess_Pool_Size;
   subtype App_Sess_Index   is Positive range 1 .. App_Sess_Pool_Size;
   No_App_Buf  : constant App_Buf_Slot_ID  := 0;
   No_App_Sess : constant App_Sess_Slot_ID := 0;

   type App_Buf_Block is record
      Rx_Buf : Byte_Array (1 .. Max_App_Rx_Stream)  := (others => 0);
      Tx_Buf : Byte_Array (1 .. Max_App_Tx_Pending) := (others => 0);
   end record;

   type App_Sess_Block is record
      Session   : Session_Context      := Unauthenticated_Session;
      AEAD_Chan : AEAD_Channel_Context := Empty_AEAD_Channel;
   end record;

   type App_Buf_Pool_Array is array (App_Buf_Index) of App_Buf_Block;

   App_Buf_Pool  : App_Buf_Pool_Array
     with Address => To_Address (Integer_Address (App_Buf_Arena_Phys));
   pragma Import (Ada, App_Buf_Pool);
   App_Buf_Used  : array (App_Buf_Index)  of Boolean := (others => False);
   App_Buf_Hint  : App_Buf_Index := 1;
   App_Sess_Pool : array (App_Sess_Index) of App_Sess_Block;
   App_Sess_Used : array (App_Sess_Index) of Boolean := (others => False);

   type Port_Role is (Port_Unknown, Port_Data_Plain, Port_Mgmt_Signed, Port_Data_AEAD);

   type App_Connection_State is record
      Bound         : Boolean              := False;
      Aborted       : Boolean              := False;
      Role          : Port_Role            := Port_Unknown;
      Local_Port    : NC.Word_16           := 0;
      Remote_Port   : NC.Word_16           := 0;
      Remote_IP     : NCNet.IPv4_Address   := NCNet.Zero_IPv4;
      Buf_Slot      : App_Buf_Slot_ID      := No_App_Buf;
      Sess_Slot     : App_Sess_Slot_ID     := No_App_Sess;
      TCB_Slot      : TCB_Slot_ID          := No_TCB_Slot;
      Rx_Len        : Natural              := 0;
      Tx_Len        : Natural              := 0;
      --  Decoupled compact auth state (~24 B/conn) so 100K authenticated
      --  SET/GET connections need zero App_Sess_Pool blocks unless MULTI/TLS.
      Auth_Ok       : Boolean              := False;
      Auth_Role     : Role_Type            := Role_None;
      Auth_Proto    : Resp_Proto_Ver       := Proto_RESP2;
      Auth_Tenant   : Opt_Tenant_ID        := No_Tenant;
      Auth_Epoch    : Epoch_Type           := 0;
      Auth_Cred_Gen : Cred_Gen_Type        := 0;
      Auth_Expires  : Tick_Type            := No_Expiration;
   end record;

   --  Reusable scratch Session_Context for non-MULTI plain RESP commands
   Scratch_Session : Session_Context := Unauthenticated_Session;

   type App_Conn_Array is array (NCTCP.Connection_ID) of App_Connection_State;

   App_Conns : App_Conn_Array
     with Address => To_Address (Integer_Address (App_Conns_Arena_Phys));
   pragma Import (Ada, App_Conns);

   --  O(active) list of Bound/pending connections so Poll_And_Process_Packet
   --  never scans all 1,048,576 slots on every Ethernet frame!
   Max_Pending_List    : constant := 2_048;
   Pending_CIDs        : array (1 .. Max_Pending_List) of NCTCP.Optional_Conn :=
     (others => NCTCP.No_Connection);
   Pending_Count       : Natural := 0;
   Sweep_Cursor        : NCTCP.Connection_ID := 1;
   Effective_Max_Conns : Positive := NCTCP.Max_TCP_Connections;

   procedure Track_Pending_CID (CID : NCTCP.Connection_ID) is
   begin
      for I in 1 .. Pending_Count loop
         if Pending_CIDs (I) = CID then
            return;
         end if;
      end loop;
      if Pending_Count < Max_Pending_List then
         Pending_Count := Pending_Count + 1;
         Pending_CIDs (Pending_Count) := CID;
      end if;
   end Track_Pending_CID;

   procedure Untrack_Pending_CID (CID : NCTCP.Connection_ID) is
   begin
      for I in 1 .. Pending_Count loop
         if Pending_CIDs (I) = CID then
            Pending_CIDs (I) := Pending_CIDs (Pending_Count);
            Pending_CIDs (Pending_Count) := NCTCP.No_Connection;
            Pending_Count := Pending_Count - 1;
            return;
         end if;
      end loop;
   end Untrack_Pending_CID;

   procedure Free_App_Sess (CID : NCTCP.Connection_ID) is
      S : constant App_Sess_Slot_ID := App_Conns (CID).Sess_Slot;
   begin
      if S /= No_App_Sess then
         Sanitize_AEAD_Channel (App_Sess_Pool (S).AEAD_Chan);
         App_Sess_Pool (S).Session   := Unauthenticated_Session;
         App_Sess_Pool (S).AEAD_Chan := Empty_AEAD_Channel;
         App_Sess_Used (S)           := False;
         App_Conns (CID).Sess_Slot   := No_App_Sess;
      end if;
   end Free_App_Sess;

   procedure Ensure_App_Sess (CID : NCTCP.Connection_ID; Ok : out Boolean) is
   begin
      if App_Conns (CID).Sess_Slot /= No_App_Sess then
         Ok := True;
         return;
      end if;
      for S in App_Sess_Index loop
         if not App_Sess_Used (S) then
            App_Sess_Used (S)                 := True;
            App_Sess_Pool (S).Session         := Unauthenticated_Session;
            App_Sess_Pool (S).Session.Conn_ID := Natural (CID);
            App_Sess_Pool (S).AEAD_Chan       := Empty_AEAD_Channel;
            App_Conns (CID).Sess_Slot         := S;
            Ok                                := True;
            return;
         end if;
      end loop;
      Ok := False;
   end Ensure_App_Sess;

   procedure Free_App_Buf (CID : NCTCP.Connection_ID) is
      S : constant App_Buf_Slot_ID := App_Conns (CID).Buf_Slot;
   begin
      if S /= No_App_Buf then
         App_Buf_Used (S)         := False;
         App_Conns (CID).Buf_Slot := No_App_Buf;
      end if;
      App_Conns (CID).Rx_Len := 0;
      App_Conns (CID).Tx_Len := 0;
   end Free_App_Buf;

   procedure Maybe_Free_App_Buf (CID : NCTCP.Connection_ID) is
   begin
      if App_Conns (CID).Rx_Len = 0 and then App_Conns (CID).Tx_Len = 0 then
         Free_App_Buf (CID);
      end if;
   end Maybe_Free_App_Buf;

   procedure Ensure_App_Buf (CID : NCTCP.Connection_ID; Ok : out Boolean) is
   begin
      if App_Conns (CID).Buf_Slot /= No_App_Buf then
         Ok := True;
         return;
      end if;
      --  Fast rotating cursor over App_Buf_Used (avoids rescanning from 1)
      declare
         Idx : App_Buf_Index := App_Buf_Hint;
      begin
         for Step in 1 .. App_Buf_Pool_Size loop
            pragma Unreferenced (Step);
            if not App_Buf_Used (Idx) then
               App_Buf_Used (Idx)       := True;
               App_Buf_Hint             := (if Idx = App_Buf_Index'Last then 1 else Idx + 1);
               App_Conns (CID).Buf_Slot := Idx;
               App_Conns (CID).Rx_Len   := 0;
               App_Conns (CID).Tx_Len   := 0;
               Ok                       := True;
               return;
            end if;
            Idx := (if Idx = App_Buf_Index'Last then 1 else Idx + 1);
         end loop;
      end;
      Ok := False;
   end Ensure_App_Buf;

   ---------------------------------------------------------------------------
   --  Portable Multicore AP Shard Execution Mailbox (via NakedCore.CPU)    --
   ---------------------------------------------------------------------------
   type AP_Mailbox_Record is record
      State        : aliased NC.Word_64    := 0; --  0=Idle, 1=Pending, 2=Done
      Is_Ping_Only : Boolean               := False;
      Ops_Done     : aliased NC.Word_64    := 0;
      Inst_Ptr     : access NakedKV_Instance := null;
      Sess         : Session_Context       := Unauthenticated_Session;
      Cmd          : Parsed_Command;
      Ticks        : Tick_Type             := 0;
      Wire         : Natural               := 0;
      Resp         : Encoded_Response;
   end record with Alignment => 64;

   Mailboxes : array (Core_ID) of AP_Mailbox_Record;

   procedure AP_Worker_Step (C : NC.Core_ID) is
      KC   : constant Core_ID := Core_ID (C);
      Prev : NC.Word_64;
   begin
      if NakedCore.CPU.Atomic_Load_64 (Mailboxes (KC).State'Address) = 1 then
         NakedCore.CPU.Full_Memory_Barrier;
         if not Mailboxes (KC).Is_Ping_Only and then Mailboxes (KC).Inst_Ptr /= null then
            declare
               Dyn_Handled : Boolean := False;
            begin
               Try_Execute_Dynamic_KV
                 (Inst      => Mailboxes (KC).Inst_Ptr.all,
                  Sess      => Mailboxes (KC).Sess,
                  Cmd       => Mailboxes (KC).Cmd,
                  Now_Ticks => Mailboxes (KC).Ticks,
                  Resp      => Mailboxes (KC).Resp,
                  Handled   => Dyn_Handled);
               if not Dyn_Handled then
                  Execute_Command
                    (Inst       => Mailboxes (KC).Inst_Ptr.all,
                     Session    => Mailboxes (KC).Sess,
                     Cmd        => Mailboxes (KC).Cmd,
                     Now_Ticks  => Mailboxes (KC).Ticks,
                     Wire_Bytes => Mailboxes (KC).Wire,
                     Resp       => Mailboxes (KC).Resp);
               end if;
            end;
         end if;
         Prev := NakedCore.CPU.Atomic_Fetch_Add_64
           (Mailboxes (KC).Ops_Done'Address, 1);
         pragma Unreferenced (Prev);
         NakedCore.CPU.Full_Memory_Barrier;
         declare
            Old_St : constant NC.Word_64 :=
              NakedCore.CPU.Atomic_Fetch_Add_64 (Mailboxes (KC).State'Address, 1);
         begin
            pragma Unreferenced (Old_St);
         end;
      end if;
   end AP_Worker_Step;

   procedure Register_SMP_Workers is
   begin
      for C in Core_ID loop
         Mailboxes (C).State        := 0;
         Mailboxes (C).Is_Ping_Only := False;
         Mailboxes (C).Ops_Done     := 0;
      end loop;
      NakedCore.CPU.Register_Worker (AP_Worker_Step'Access);
   end Register_SMP_Workers;

   procedure Verify_Simultaneous_Multicore
     (Online_Count : Positive;
      Verified     : out Boolean)
   is
      Done_All : Boolean := False;
   begin
      if Online_Count <= 1 then
         Verified := True;
         return;
      end if;

      --  Launch simultaneous parallel barrier jobs across all online APs
      for C in 1 .. Online_Count - 1 loop
         if C < Max_Cores then
            Mailboxes (Core_ID (C)).Is_Ping_Only := True;
            Mailboxes (Core_ID (C)).State        := 1;
         end if;
      end loop;
      NakedCore.CPU.Full_Memory_Barrier;

      for C in 1 .. Online_Count - 1 loop
         if C < Max_Cores then
            NakedCore.CPU.Send_IPI (NC.Core_ID (C));
         end if;
      end loop;

      for Spin in 1 .. 500_000 loop
         pragma Unreferenced (Spin);
         Done_All := True;
         for C in 1 .. Online_Count - 1 loop
            if C < Max_Cores then
               if NakedCore.CPU.Atomic_Load_64
                    (Mailboxes (Core_ID (C)).State'Address) /= 2
               then
                  Done_All := False;
               end if;
            end if;
         end loop;
         exit when Done_All;
         NakedCore.CPU.Pause;
      end loop;

      for C in 1 .. Online_Count - 1 loop
         if C < Max_Cores then
            Mailboxes (Core_ID (C)).Is_Ping_Only := False;
            Mailboxes (Core_ID (C)).State        := 0;
            --  Reset Ops_Done after boot barrier so telemetry counts database ops
            Mailboxes (Core_ID (C)).Ops_Done     := 0;
         end if;
      end loop;
      NakedCore.CPU.Full_Memory_Barrier;
      Verified := Done_All;
   end Verify_Simultaneous_Multicore;

   function Core_Executed_Ops (C : Core_ID) return Unsigned_64 is
   begin
      return Unsigned_64 (NakedCore.CPU.Atomic_Load_64 (Mailboxes (C).Ops_Done'Address));
   end Core_Executed_Ops;

   procedure Increment_BSP_Ops is
      Prev : NC.Word_64;
   begin
      Prev := NakedCore.CPU.Atomic_Fetch_Add_64 (Mailboxes (0).Ops_Done'Address, 1);
      pragma Unreferenced (Prev);
   end Increment_BSP_Ops;

   ---------------------------------------------------------------------------
   --  NIC <-> NakedCore.Networking Frame Conversion & Transmission         --
   ---------------------------------------------------------------------------
   procedure Send_NC_Frame_On_NIC
     (Frame : NCNet.Frame_Buffer;
      Len   : NCNet.Frame_Length)
   is
      Raw_Out : Byte_Array (1 .. Max_Eth_Frame_Size);
      Sent_OK : Boolean;
   begin
      if Len = 0 then
         return;
      end if;
      for I in 1 .. Len loop
         Raw_Out (I) := Frame (I);
      end loop;
      NIC_Transmit_Frame (Raw_Out (1 .. Len), Len, Sent_OK);
   end Send_NC_Frame_On_NIC;

   procedure Init_Network_Stack
     (Local_MAC         : MAC_Address;
      Server_Ident_Seed : Bytes_32_Array;
      Local_IP          : IPv4_Addr := Default_Appliance_IP)
   is
      NC_MAC : NCNet.MAC_Address;
      NC_IP  : NCNet.IPv4_Address;
      St     : NC.Status_Code;
      Map_OK : Boolean;
   begin
      Map_TCB_Arena (Net_Ctx_Arena_Phys, Net_Arena_Map_Bytes, Map_OK);
      pragma Assert (Map_OK);
      Map_TCB_Arena (App_Buf_Arena_Phys, App_Buf_Map_Bytes, Map_OK);
      pragma Assert (Map_OK);
      App_Buf_Hint := 1;

      for I in 1 .. 6 loop
         NC_MAC (I) := Local_MAC (I);
      end loop;
      for I in 1 .. 4 loop
         NC_IP (I) := Local_IP (I);
      end loop;

      Our_Ident_Seed := Server_Ident_Seed;
      for S in App_Buf_Index loop
         App_Buf_Used (S) := False;
      end loop;
      for S in App_Sess_Index loop
         App_Sess_Used (S) := False;
      end loop;
      Pending_Count := 0;
      for CID in NCTCP.Connection_ID loop
         App_Conns (CID).Bound         := False;
         App_Conns (CID).Aborted       := False;
         App_Conns (CID).Role          := Port_Unknown;
         App_Conns (CID).Local_Port    := 0;
         App_Conns (CID).Remote_Port   := 0;
         App_Conns (CID).Remote_IP     := NCNet.Zero_IPv4;
         App_Conns (CID).Buf_Slot      := No_App_Buf;
         App_Conns (CID).Sess_Slot     := No_App_Sess;
         App_Conns (CID).TCB_Slot      := No_TCB_Slot;
         App_Conns (CID).Rx_Len        := 0;
         App_Conns (CID).Tx_Len        := 0;
         App_Conns (CID).Auth_Ok       := False;
         App_Conns (CID).Auth_Role     := Role_None;
         App_Conns (CID).Auth_Proto    := Proto_RESP2;
         App_Conns (CID).Auth_Tenant   := No_Tenant;
         App_Conns (CID).Auth_Epoch    := 0;
         App_Conns (CID).Auth_Cred_Gen := 0;
         App_Conns (CID).Auth_Expires  := No_Expiration;
      end loop;

      NCStk.Initialize
        (Ctx       => Net_Ctx,
         Local_MAC => NC_MAC,
         Local_IP  => NC_IP);

      NCTCP.Listen (Net_Ctx.TCP, NCNet.Port_Number (Default_RESP_Port), St);
      NCTCP.Listen (Net_Ctx.TCP, NCNet.Port_Number (Default_Mgmt_Port), St);
      NCTCP.Listen (Net_Ctx.TCP, NCNet.Port_Number (Default_TLS_AEAD_Port), St);
   end Init_Network_Stack;

   procedure Release_App_Conn
     (Inst : in out NakedKV_Instance;
      CID  : NCTCP.Connection_ID)
   is
   begin
      if App_Conns (CID).Bound then
         declare
            SS : constant App_Sess_Slot_ID := App_Conns (CID).Sess_Slot;
         begin
            if SS /= No_App_Sess
              and then App_Sess_Pool (SS).Session.Authenticated
              and then App_Sess_Pool (SS).Session.Tenant in Tenant_ID
            then
               Close_Connection (Inst.Tenants, App_Sess_Pool (SS).Session.Tenant);
            elsif App_Conns (CID).Auth_Ok
              and then App_Conns (CID).Auth_Tenant in Tenant_ID
            then
               Close_Connection (Inst.Tenants, App_Conns (CID).Auth_Tenant);
            end if;
         end;
         Free_App_Sess (CID);
         Free_App_Buf (CID);
         Untrack_Pending_CID (CID);
         if App_Conns (CID).TCB_Slot /= No_TCB_Slot then
            Free_TCB (App_Conns (CID).TCB_Slot);
            App_Conns (CID).TCB_Slot := No_TCB_Slot;
         end if;
         App_Conns (CID).Bound         := False;
         App_Conns (CID).Aborted       := False;
         App_Conns (CID).Role          := Port_Unknown;
         App_Conns (CID).Local_Port    := 0;
         App_Conns (CID).Remote_Port   := 0;
         App_Conns (CID).Remote_IP     := NCNet.Zero_IPv4;
         App_Conns (CID).Buf_Slot      := No_App_Buf;
         App_Conns (CID).Sess_Slot     := No_App_Sess;
         App_Conns (CID).TCB_Slot      := No_TCB_Slot;
         App_Conns (CID).Rx_Len        := 0;
         App_Conns (CID).Tx_Len        := 0;
         App_Conns (CID).Auth_Ok       := False;
         App_Conns (CID).Auth_Role     := Role_None;
         App_Conns (CID).Auth_Proto    := Proto_RESP2;
         App_Conns (CID).Auth_Tenant   := No_Tenant;
         App_Conns (CID).Auth_Epoch    := 0;
         App_Conns (CID).Auth_Cred_Gen := 0;
         App_Conns (CID).Auth_Expires  := No_Expiration;
      end if;
   end Release_App_Conn;

   procedure Sync_Conn_Lifecycle
     (Inst : in out NakedKV_Instance;
      CID  : NCTCP.Connection_ID)
   is
      use type NC.Word_16;
      use type NCNet.IPv4_Address;
      use type NCTCP.TCP_State;
      TC : NCTCP.TCP_Connection renames Net_Ctx.TCP.Conns (CID);
   begin
      if TC.State in NCTCP.TCP_Closed | NCTCP.TCP_Listen | NCTCP.TCP_Time_Wait then
         if App_Conns (CID).Bound then
            Release_App_Conn (Inst, CID);
         end if;
         return;
      end if;

      if App_Conns (CID).Bound then
         if App_Conns (CID).Local_Port /= TC.Local_Port
           or else App_Conns (CID).Remote_Port /= TC.Remote_Port
           or else App_Conns (CID).Remote_IP /= TC.Remote_IP
         then
            Release_App_Conn (Inst, CID);
         end if;
      end if;

      if not App_Conns (CID).Bound
        and then TC.State in NCTCP.TCP_Established | NCTCP.TCP_Close_Wait
      then
         declare
            T_Slot : TCB_Slot_ID := No_TCB_Slot;
            T_OK   : Boolean     := False;
         begin
            Alloc_TCB (T_Slot, T_OK);
            pragma Unreferenced (T_OK);
            App_Conns (CID).Bound         := True;
            App_Conns (CID).Aborted       := False;
            App_Conns (CID).Role          := Port_Unknown;
            App_Conns (CID).Buf_Slot      := No_App_Buf;
            App_Conns (CID).Sess_Slot     := No_App_Sess;
            App_Conns (CID).TCB_Slot      := T_Slot;
            App_Conns (CID).Rx_Len        := 0;
            App_Conns (CID).Tx_Len        := 0;
            App_Conns (CID).Auth_Ok       := False;
            App_Conns (CID).Auth_Role     := Role_None;
            App_Conns (CID).Auth_Proto    := Proto_RESP2;
            App_Conns (CID).Auth_Tenant   := No_Tenant;
            App_Conns (CID).Auth_Epoch    := 0;
            App_Conns (CID).Auth_Cred_Gen := 0;
            App_Conns (CID).Auth_Expires  := No_Expiration;
            App_Conns (CID).Local_Port  := TC.Local_Port;
            App_Conns (CID).Remote_Port := TC.Remote_Port;
         end;
         App_Conns (CID).Remote_IP   := TC.Remote_IP;
         if TC.Local_Port = NC.Word_16 (Default_RESP_Port) then
            App_Conns (CID).Role := Port_Data_Plain;
         elsif TC.Local_Port = NC.Word_16 (Default_Mgmt_Port) then
            App_Conns (CID).Role := Port_Mgmt_Signed;
         elsif TC.Local_Port = NC.Word_16 (Default_TLS_AEAD_Port) then
            App_Conns (CID).Role := Port_Data_AEAD;
         else
            App_Conns (CID).Role := Port_Unknown;
         end if;
      end if;
   end Sync_Conn_Lifecycle;

   procedure Generate_Ephemeral_Entropy (Out_32 : out Bytes_32_Array) is
      T1  : constant Unsigned_64 := Unsigned_64 (NakedCore.Boot.Clock_Nanoseconds);
      Ok  : Boolean;
      Rnd : Unsigned_64;
   begin
      Out_32 := (others => 0);
      Entropy_Counter := Entropy_Counter + 1;
      Try_Hardware_Entropy (Ok, Rnd);
      if not Ok then
         Rnd := T1 * 16#9E37_79B9_7F4A_7C15#;
      end if;
      for B in 0 .. 7 loop
         Out_32 (1 + B)  := Byte (Shift_Right (T1, B * 8) and 16#FF#);
         Out_32 (9 + B)  := Byte (Shift_Right (Rnd, B * 8) and 16#FF#);
         Out_32 (17 + B) := Byte (Shift_Right (Entropy_Counter, B * 8) and 16#FF#);
         Out_32 (25 + B) := Byte (Shift_Right (T1 xor Rnd, B * 8) and 16#FF#);
      end loop;
   end Generate_Ephemeral_Entropy;

   procedure Shift_Rx_Buffer (CID : NCTCP.Connection_ID; Consumed : Natural) is
      S : constant App_Buf_Slot_ID := App_Conns (CID).Buf_Slot;
   begin
      if S = No_App_Buf then
         App_Conns (CID).Rx_Len := 0;
         return;
      end if;
      if Consumed < App_Conns (CID).Rx_Len then
         declare
            Rem_B : constant Natural := App_Conns (CID).Rx_Len - Consumed;
         begin
            for K in 1 .. Rem_B loop
               App_Buf_Pool (S).Rx_Buf (K) := App_Buf_Pool (S).Rx_Buf (Consumed + K);
            end loop;
            for K in Rem_B + 1 .. App_Conns (CID).Rx_Len loop
               App_Buf_Pool (S).Rx_Buf (K) := 0;
            end loop;
            App_Conns (CID).Rx_Len := Rem_B;
         end;
      else
         for K in 1 .. App_Conns (CID).Rx_Len loop
            App_Buf_Pool (S).Rx_Buf (K) := 0;
         end loop;
         App_Conns (CID).Rx_Len := 0;
         Maybe_Free_App_Buf (CID);
      end if;
   end Shift_Rx_Buffer;

   procedure Shift_Tx_Buffer (CID : NCTCP.Connection_ID; Sent : Natural) is
      S : constant App_Buf_Slot_ID := App_Conns (CID).Buf_Slot;
   begin
      if S = No_App_Buf then
         App_Conns (CID).Tx_Len := 0;
         return;
      end if;
      if Sent < App_Conns (CID).Tx_Len then
         declare
            Rem_B : constant Natural := App_Conns (CID).Tx_Len - Sent;
         begin
            for K in 1 .. Rem_B loop
               App_Buf_Pool (S).Tx_Buf (K) := App_Buf_Pool (S).Tx_Buf (Sent + K);
            end loop;
            for K in Rem_B + 1 .. App_Conns (CID).Tx_Len loop
               App_Buf_Pool (S).Tx_Buf (K) := 0;
            end loop;
            App_Conns (CID).Tx_Len := Rem_B;
         end;
      else
         for K in 1 .. App_Conns (CID).Tx_Len loop
            App_Buf_Pool (S).Tx_Buf (K) := 0;
         end loop;
         App_Conns (CID).Tx_Len := 0;
         Maybe_Free_App_Buf (CID);
      end if;
   end Shift_Tx_Buffer;

   procedure Queue_Tx_Bytes (CID : NCTCP.Connection_ID; Bytes : Byte_Array) is
      Has_Buf : Boolean;
      S       : App_Buf_Slot_ID;
   begin
      if Bytes'Length = 0 then
         return;
      end if;
      Ensure_App_Buf (CID, Has_Buf);
      if not Has_Buf then
         return;
      end if;
      S := App_Conns (CID).Buf_Slot;
      if App_Conns (CID).Tx_Len + Bytes'Length <= Max_App_Tx_Pending then
         for I in 0 .. Bytes'Length - 1 loop
            App_Buf_Pool (S).Tx_Buf (App_Conns (CID).Tx_Len + 1 + I) :=
              Bytes (Bytes'First + I);
         end loop;
         App_Conns (CID).Tx_Len := App_Conns (CID).Tx_Len + Bytes'Length;
      end if;
   end Queue_Tx_Bytes;

   procedure Flush_Conn_TX (CID : NCTCP.Connection_ID; Now_Ms : NC.Word_64) is
      use type NC.Status_Code;
      S : App_Buf_Slot_ID;
   begin
      if not App_Conns (CID).Bound or else App_Conns (CID).Tx_Len = 0 then
         return;
      end if;

      --  Batch-flush up to 8 MSS segments per call so pipelined responses
      --  drain in a single pass instead of stalling at 1460 bytes.
      for Seg in 1 .. 8 loop
         pragma Unreferenced (Seg);
         S := App_Conns (CID).Buf_Slot;
         exit when S = No_App_Buf or else App_Conns (CID).Tx_Len = 0;

         declare
            Chunk_Len : constant Natural :=
              (if App_Conns (CID).Tx_Len <= NCNet.Max_TCP_MSS
               then App_Conns (CID).Tx_Len
               else NCNet.Max_TCP_MSS);
            NC_Pay    : NC.Byte_Array (1 .. Chunk_Len);
            Out_Frame : NCNet.Frame_Buffer;
            Out_Len   : NCNet.Frame_Length;
            Has_Frame : Boolean;
            St        : NC.Status_Code;
         begin
            for I in 1 .. Chunk_Len loop
               NC_Pay (I) := App_Buf_Pool (S).Tx_Buf (I);
            end loop;
            NCTCP.Send
              (Eng       => Net_Ctx.TCP,
               Cfg       => Net_Ctx.Config,
               Conn      => CID,
               Payload   => NC_Pay,
               Now_Ms    => Now_Ms,
               Out_Frame => Out_Frame,
               Out_Len   => Out_Len,
               Has_Frame => Has_Frame,
               Status    => St);
            exit when St /= NC.Status_OK or else not Has_Frame or else Out_Len = 0;
            Send_NC_Frame_On_NIC (Out_Frame, Out_Len);
            Shift_Tx_Buffer (CID, Chunk_Len);
         end;
      end loop;
   end Flush_Conn_TX;

   ---------------------------------------------------------------------------
   --  Multicore Shard Routing Coordinator                                  --
   ---------------------------------------------------------------------------
   procedure Execute_Routed_On_Owner_Core
     (Inst       : aliased in out NakedKV_Instance;
      Sess       : in out Session_Context;
      Cmd        : Parsed_Command;
      Now_Ticks  : Tick_Type;
      Wire_Bytes : Natural;
      Resp       : out Encoded_Response)
   is
      Target_Core : Core_ID := 0;
   begin
      if Arg_Equals_Upper (Cmd.Args (1), "NAKEDINFO") then
         Encode_Simple_String ("NakedKV-BareMetal-NakedCore-WX-AEAD-SMP-OK", Resp);
         return;
      elsif Arg_Equals_Upper (Cmd.Args (1), "CORESTATS") then
         declare
            Active_AP_Ops : Unsigned_64 := 0;
         begin
            for C in Core_ID range 1 .. Core_ID'Last loop
               Active_AP_Ops := Active_AP_Ops + Core_Executed_Ops (C);
            end loop;
            Encode_Integer (Integer_64 (Active_AP_Ops and 16#7FFF_FFFF#), Resp);
            return;
         end;
      elsif Arg_Equals_Upper (Cmd.Args (1), "TELEMETRY") then
         declare
            Buf     : String (1 .. 160);
            Pos     : Natural := 0;
            Tot_Ops : Unsigned_64 := 0;
            Temp_OK : Boolean := False;
            Temp_C  : Natural := 0;
            Pwr_OK  : Boolean := False;
            Pwr_MW  : Unsigned_64 := 0;

            procedure App_S (S : String) is
            begin
               for K in S'Range loop
                  exit when Pos >= Buf'Last;
                  Pos := Pos + 1;
                  Buf (Pos) := S (K);
               end loop;
            end App_S;

            procedure App_U (V : Unsigned_64) is
               Tmp : String (1 .. 20);
               Idx : Natural := 0;
               Cur : Unsigned_64 := V;
            begin
               if Cur = 0 then
                  App_S ("0");
                  return;
               end if;
               while Cur > 0 and then Idx < Tmp'Last loop
                  Idx := Idx + 1;
                  Tmp (Idx) := Character'Val (Character'Pos ('0') + Natural (Cur mod 10));
                  Cur := Cur / 10;
               end loop;
               for K in reverse 1 .. Idx loop
                  exit when Pos >= Buf'Last;
                  Pos := Pos + 1;
                  Buf (Pos) := Tmp (K);
               end loop;
            end App_U;
         begin
            for C in Core_ID loop
               Tot_Ops := Tot_Ops + Core_Executed_Ops (C);
            end loop;
            Read_CPU_Telemetry (Temp_OK, Temp_C, Pwr_OK, Pwr_MW);
            App_S ("conn="); App_U (Unsigned_64 (Net_Ctx.TCP.Active_Count));
            App_S ("/");     App_U (Unsigned_64 (Effective_Max_Conns));
            App_S (" ho=");  App_U (Unsigned_64 (Net_Ctx.TCP.Half_Open_Count));
            App_S (" arena="); App_U (Unsigned_64 (Arena_Active_Count));
            App_S ("/");     App_U (Unsigned_64 (Arena_Capacity));
            App_S (" buf="); App_U (Unsigned_64 (App_Buf_In_Use));
            App_S (" sess="); App_U (Unsigned_64 (App_Sess_In_Use));
            if Dyn_Runtime_Ready then
               App_S (" tenants="); App_U (Unsigned_64 (Dyn_Active_Tenants));
               App_S ("/");         App_U (Unsigned_64 (Dyn_Max_Tenants));
               App_S (" kv=");      App_U (Unsigned_64 (Dyn_Used_Keys));
               App_S ("/");         App_U (Unsigned_64 (Dyn_Max_Keys));
               App_S (" kvc=");     App_U (Unsigned_64 (Dyn_KV_Chunks));
               App_S (" kvm=");     App_U (Dyn_KV_Alloc_Bytes / (1024 * 1024));
               App_S ("M");
            else
               declare
                  KV_Used    : Unsigned_64 := 0;
                  Ten_Active : Unsigned_64 := 0;
               begin
                  for T in Tenant_ID loop
                     if Inst.Tenants.Tenants (T).State = State_Active then
                        Ten_Active := Ten_Active + 1;
                     end if;
                     KV_Used := KV_Used + Unsigned_64 (Inst.Tenants.Tenants (T).Charged_Slots);
                  end loop;
                  App_S (" tenants="); App_U (Ten_Active);
                  App_S ("/");         App_U (Unsigned_64 (Max_Tenants));
                  App_S (" kv=");      App_U (KV_Used);
                  App_S ("/");         App_U (Unsigned_64 (Inst.Tenants.Reserved_Total));
               end;
            end if;
            App_S (" ops="); App_U (Tot_Ops);
            App_S (" temp=");
            if Temp_OK then
               App_U (Unsigned_64 (Temp_C)); App_S ("C");
            else
               App_S ("N/A");
            end if;
            App_S (" pwr=");
            if Pwr_OK then
               App_U (Pwr_MW / 1_000); App_S (".");
               App_U ((Pwr_MW / 100) mod 10); App_S ("W");
            else
               App_S ("N/A");
            end if;
            Encode_Simple_String (Buf (1 .. Pos), Resp);
            return;
         end;
      elsif Arg_Equals_Upper (Cmd.Args (1), "QUIT") then
         Encode_Simple_String ("OK", Resp);
         return;
      end if;

      if Sess.Authenticated
        and then Sess.Tenant in Tenant_ID
        and then Cmd.Argc >= 2
        and then Cmd.Args (2).Len in 1 .. Max_Key_Len
        and then not Arg_Equals_Upper (Cmd.Args (1), "AUTH")
        and then not Arg_Equals_Upper (Cmd.Args (1), "HELLO")
        and then not Arg_Equals_Upper (Cmd.Args (1), "PING")
      then
         declare
            K   : constant Key_Type :=
              Make_Key (Cmd.Args (2).Bytes (1 .. Cmd.Args (2).Len));
            Shd : constant Shard_ID :=
              Resolve_Logical_Shard (Inst.Routing, Sess.Tenant, K);
         begin
            Target_Core := Resolve_Owner_Core (Inst.Routing, Shd);
         end;
      end if;

      if Target_Core = 0
        or else not NakedCore.CPU.Core_Is_Online (NC.Core_ID (Target_Core))
      then
         declare
            Dyn_Handled : Boolean := False;
         begin
            Try_Execute_Dynamic_KV (Inst, Sess, Cmd, Now_Ticks, Resp, Dyn_Handled);
            if not Dyn_Handled then
               Execute_Command (Inst, Sess, Cmd, Now_Ticks, Wire_Bytes, Resp);
            end if;
         end;
         Increment_BSP_Ops;
      else
         Mailboxes (Target_Core).Inst_Ptr     := Inst'Unchecked_Access;
         Mailboxes (Target_Core).Sess         := Sess;
         Mailboxes (Target_Core).Cmd          := Cmd;
         Mailboxes (Target_Core).Ticks        := Now_Ticks;
         Mailboxes (Target_Core).Wire         := Wire_Bytes;
         Mailboxes (Target_Core).Is_Ping_Only := False;
         NakedCore.CPU.Full_Memory_Barrier;
         Mailboxes (Target_Core).State        := 1;
         NakedCore.CPU.Full_Memory_Barrier;
         NakedCore.CPU.Send_IPI (NC.Core_ID (Target_Core));

         for Spin in 1 .. 2_000_000 loop
            pragma Unreferenced (Spin);
            exit when NakedCore.CPU.Atomic_Load_64
              (Mailboxes (Target_Core).State'Address) = 2;
            NakedCore.CPU.Pause;
         end loop;

         NakedCore.CPU.Full_Memory_Barrier;
         Mailboxes (Target_Core).State    := 0;
         Sess                             := Mailboxes (Target_Core).Sess;
         Resp                             := Mailboxes (Target_Core).Resp;
         Mailboxes (Target_Core).Inst_Ptr := null;
      end if;
   end Execute_Routed_On_Owner_Core;

   ---------------------------------------------------------------------------
   --  Protocol Stream Processors (:6379, :6380, :6381)                     --
   ---------------------------------------------------------------------------
   procedure Process_Plain_RESP_Stream
     (Inst      : aliased in out NakedKV_Instance;
      CID       : NCTCP.Connection_ID;
      Now_Ticks : Tick_Type)
   is
      Frames_Done : Natural := 0;
   begin
      while App_Conns (CID).Rx_Len > 0
        and then App_Conns (CID).Buf_Slot /= No_App_Buf
        and then Frames_Done < Max_Frames_Per_Poll
        and then App_Conns (CID).Tx_Len + Max_Wire_Resp <= Max_App_Tx_Pending
      loop
         declare
            S        : constant App_Buf_Index := App_Conns (CID).Buf_Slot;
            P_Stat   : Parse_Status;
            Consumed : Natural;
            Cmd      : Parsed_Command;
            Resp     : Encoded_Response;
         begin
            Parse_Next_Frame
              (App_Buf_Pool (S).Rx_Buf (1 .. App_Conns (CID).Rx_Len),
               P_Stat, Consumed, Cmd);
            exit when P_Stat = Parse_Incomplete;

            if P_Stat /= Parse_OK then
               Encode_Error ("ERR Protocol error in RESP frame", Resp);
               Shift_Rx_Buffer (CID, App_Conns (CID).Rx_Len);
            else
               declare
                  SS     : App_Sess_Slot_ID;
                  Has_SS : Boolean;
               begin
                  if App_Conns (CID).Sess_Slot /= No_App_Sess then
                     SS := App_Conns (CID).Sess_Slot;
                     Execute_Routed_On_Owner_Core
                       (Inst, App_Sess_Pool (SS).Session, Cmd, Now_Ticks, Consumed, Resp);
                     --  Sync compact auth state and release pool slot once MULTI ends
                     App_Conns (CID).Auth_Ok       := App_Sess_Pool (SS).Session.Authenticated;
                     App_Conns (CID).Auth_Tenant   := App_Sess_Pool (SS).Session.Tenant;
                     App_Conns (CID).Auth_Epoch    := App_Sess_Pool (SS).Session.Epoch;
                     App_Conns (CID).Auth_Cred_Gen := App_Sess_Pool (SS).Session.Cred_Gen;
                     App_Conns (CID).Auth_Role     := App_Sess_Pool (SS).Session.Role;
                     App_Conns (CID).Auth_Expires  := App_Sess_Pool (SS).Session.Expires_At;
                     App_Conns (CID).Auth_Proto    := App_Sess_Pool (SS).Session.Proto;
                     if not App_Sess_Pool (SS).Session.In_Multi then
                        Free_App_Sess (CID);
                     end if;
                  else
                     --  Decoupled fast path: hydrate scratch Session_Context from
                     --  the compact ~24 B auth state on App_Conns (CID).
                     Scratch_Session.Authenticated := App_Conns (CID).Auth_Ok;
                     Scratch_Session.Tenant        := App_Conns (CID).Auth_Tenant;
                     Scratch_Session.Epoch         := App_Conns (CID).Auth_Epoch;
                     Scratch_Session.Cred_Gen      := App_Conns (CID).Auth_Cred_Gen;
                     Scratch_Session.Role          := App_Conns (CID).Auth_Role;
                     Scratch_Session.Expires_At    := App_Conns (CID).Auth_Expires;
                     Scratch_Session.Proto         := App_Conns (CID).Auth_Proto;
                     Scratch_Session.Conn_ID       := Natural (CID);
                     Scratch_Session.In_Multi      := False;
                     Scratch_Session.Txn_Count     := 0;

                     Execute_Routed_On_Owner_Core
                       (Inst, Scratch_Session, Cmd, Now_Ticks, Consumed, Resp);

                     App_Conns (CID).Auth_Ok       := Scratch_Session.Authenticated;
                     App_Conns (CID).Auth_Tenant   := Scratch_Session.Tenant;
                     App_Conns (CID).Auth_Epoch    := Scratch_Session.Epoch;
                     App_Conns (CID).Auth_Cred_Gen := Scratch_Session.Cred_Gen;
                     App_Conns (CID).Auth_Role     := Scratch_Session.Role;
                     App_Conns (CID).Auth_Expires  := Scratch_Session.Expires_At;
                     App_Conns (CID).Auth_Proto    := Scratch_Session.Proto;

                     if Scratch_Session.In_Multi then
                        Ensure_App_Sess (CID, Has_SS);
                        if Has_SS then
                           SS := App_Conns (CID).Sess_Slot;
                           App_Sess_Pool (SS).Session := Scratch_Session;
                        else
                           Encode_Error ("ERR session pool exhausted", Resp);
                        end if;
                     end if;
                  end if;
               end;
               Zeroize_Command (Cmd);
               Shift_Rx_Buffer (CID, Consumed);
            end if;

            Frames_Done := Frames_Done + 1;
            Queue_Tx_Bytes (CID, Resp.Bytes (1 .. Resp.Len));
         end;
      end loop;
   end Process_Plain_RESP_Stream;

   procedure Process_Signed_Mgmt_Stream
     (Inst : in out NakedKV_Instance;
      Mgmt : in out Mgmt_State;
      CID  : NCTCP.Connection_ID)
   is
   begin
      while App_Conns (CID).Rx_Len >= 2
        and then App_Conns (CID).Buf_Slot /= No_App_Buf
        and then App_Conns (CID).Tx_Len + Max_Wire_Resp <= Max_App_Tx_Pending
      loop
         declare
            S     : constant App_Buf_Index := App_Conns (CID).Buf_Slot;
            F_Len : constant Natural :=
              Natural (App_Buf_Pool (S).Rx_Buf (1)) * 256 +
              Natural (App_Buf_Pool (S).Rx_Buf (2));
            Resp  : Encoded_Response;
         begin
            if F_Len not in 73 .. 584 then
               Encode_Error ("ERR Invalid signed management frame length", Resp);
               Shift_Rx_Buffer (CID, App_Conns (CID).Rx_Len);
               Queue_Tx_Bytes (CID, Resp.Bytes (1 .. Resp.Len));
               exit;
            end if;

            exit when App_Conns (CID).Rx_Len < 2 + F_Len;

            Execute_Signed_Management_Frame
              (Inst         => Inst,
               Mgmt         => Mgmt,
               Signed_Frame => App_Buf_Pool (S).Rx_Buf (3 .. 2 + F_Len),
               Resp         => Resp);

            Shift_Rx_Buffer (CID, 2 + F_Len);
            Queue_Tx_Bytes (CID, Resp.Bytes (1 .. Resp.Len));
         end;
      end loop;
   end Process_Signed_Mgmt_Stream;

   procedure Process_AEAD_Encrypted_Stream
     (Inst        : aliased in out NakedKV_Instance;
      CID         : NCTCP.Connection_ID;
      Now_Ticks   : Tick_Type;
      Abort_Close : out Boolean)
   is
      Frames_Done : Natural := 0;
   begin
      Abort_Close := False;

      declare
         Has_SS : Boolean;
         SS     : App_Sess_Slot_ID;
      begin
         Ensure_App_Sess (CID, Has_SS);
         if not Has_SS then
            Abort_Close := True;
            return;
         end if;
         SS := App_Conns (CID).Sess_Slot;

         if not App_Sess_Pool (SS).AEAD_Chan.Established then
            if App_Conns (CID).Rx_Len < 32
              or else App_Conns (CID).Buf_Slot = No_App_Buf
            then
               return;
            end if;

            declare
               S            : constant App_Buf_Index  := App_Conns (CID).Buf_Slot;
               Cli_PK       : constant Bytes_32_Array := App_Buf_Pool (S).Rx_Buf (1 .. 32);
               Eph_Entropy  : Bytes_32_Array;
               Server_Hello : Bytes_96_Array;
            begin
               Generate_Ephemeral_Entropy (Eph_Entropy);
               Server_Accept_Encrypted_Handshake
                 (Client_Eph_PK     => Cli_PK,
                  Ephemeral_Entropy => Eph_Entropy,
                  Server_Ident_Seed => Our_Ident_Seed,
                  Server_Hello_Out  => Server_Hello,
                  Channel_Out       => App_Sess_Pool (SS).AEAD_Chan);
               Zeroize_Bytes_32 (Eph_Entropy);
               Shift_Rx_Buffer (CID, 32);
               Queue_Tx_Bytes (CID, Server_Hello);
            end;
         end if;

         while App_Conns (CID).Rx_Len > 0
           and then App_Conns (CID).Buf_Slot /= No_App_Buf
           and then Frames_Done < Max_Frames_Per_Poll
           and then App_Conns (CID).Tx_Len + Max_AEAD_Wire_Len <= Max_App_Tx_Pending
         loop
            declare
               S           : constant App_Buf_Index := App_Conns (CID).Buf_Slot;
               Complete    : Boolean;
               Auth_Failed : Boolean;
               Consumed    : Natural;
               Plain_Buf   : Byte_Array (1 .. Max_AEAD_Plain_Len) := (others => 0);
               Plain_Len   : Natural;
               P_Stat      : Parse_Status;
               P_Cons      : Natural;
               Cmd         : Parsed_Command;
               Resp        : Encoded_Response;
               Sealed_Buf  : Byte_Array (1 .. Max_AEAD_Wire_Len) := (others => 0);
               Sealed_Len  : Natural;
               Seal_OK     : Boolean;
            begin
               AEAD_Open_Next_Record
                 (Channel     => App_Sess_Pool (SS).AEAD_Chan,
                  Wire_In     => App_Buf_Pool (S).Rx_Buf (1 .. App_Conns (CID).Rx_Len),
                  Complete    => Complete,
                  Auth_Failed => Auth_Failed,
                  Consumed    => Consumed,
                  Plain_Out   => Plain_Buf,
                  Plain_Len   => Plain_Len);

               if Auth_Failed then
                  Plain_Buf               := (others => 0);
                  App_Conns (CID).Aborted := True;
                  Abort_Close             := True;
                  return;
               end if;

               exit when not Complete;

               Shift_Rx_Buffer (CID, Consumed);

               Parse_Next_Frame (Plain_Buf (1 .. Plain_Len), P_Stat, P_Cons, Cmd);
               Plain_Buf := (others => 0);

               if P_Stat /= Parse_OK then
                  Encode_Error ("ERR Encrypted RESP syntax error", Resp);
               else
                  Execute_Routed_On_Owner_Core
                    (Inst, App_Sess_Pool (SS).Session, Cmd, Now_Ticks, Plain_Len, Resp);
                  Zeroize_Command (Cmd);
               end if;

               AEAD_Seal_Record
                 (Channel   => App_Sess_Pool (SS).AEAD_Chan,
                  Plain     => Resp.Bytes (1 .. Resp.Len),
                  Wire_Out  => Sealed_Buf,
                  Wire_Len  => Sealed_Len,
                  Status_OK => Seal_OK);

               Frames_Done := Frames_Done + 1;
               if Seal_OK then
                  Queue_Tx_Bytes (CID, Sealed_Buf (1 .. Sealed_Len));
               end if;
            end;
         end loop;
      end;
   end Process_AEAD_Encrypted_Stream;

   procedure Service_Connection_Data
     (Inst      : aliased in out NakedKV_Instance;
      Mgmt      : in out Mgmt_State;
      CID       : NCTCP.Connection_ID;
      Now_Ticks : Tick_Type)
   is
      use type NC.Status_Code;
      use type NCTCP.TCP_State;
      Now_Ms      : constant NC.Word_64 := NC.Word_64 (Now_Ticks);
      Space       : Natural;
      Bytes_Read  : Natural := 0;
      EOF_Seen    : Boolean := False;
      St          : NC.Status_Code;
      Abort_Close : Boolean := False;
      Close_Frame : NCNet.Frame_Buffer;
      Close_Len   : NCNet.Frame_Length;
      Has_Close   : Boolean;
   begin
      Sync_Conn_Lifecycle (Inst, CID);
      if not App_Conns (CID).Bound then
         return;
      end if;

      Space := Max_App_Rx_Stream - App_Conns (CID).Rx_Len;
      if Space > 0 then
         declare
            Pull_Buf : NC.Byte_Array (1 .. Space);
         begin
            NCTCP.Receive
              (Eng         => Net_Ctx.TCP,
               Conn        => CID,
               Dst_Buf     => Pull_Buf,
               Bytes_Read  => Bytes_Read,
               EOF_Reached => EOF_Seen,
               Status      => St);
            if St = NC.Status_OK and then Bytes_Read > 0 then
               declare
                  Has_Buf : Boolean;
                  S       : App_Buf_Slot_ID;
               begin
                  Ensure_App_Buf (CID, Has_Buf);
                  if Has_Buf then
                     S := App_Conns (CID).Buf_Slot;
                     for I in 1 .. Bytes_Read loop
                        App_Buf_Pool (S).Rx_Buf (App_Conns (CID).Rx_Len + I) := Pull_Buf (I);
                     end loop;
                     App_Conns (CID).Rx_Len := App_Conns (CID).Rx_Len + Bytes_Read;
                  end if;
               end;
            end if;
         end;
      else
         EOF_Seen := Net_Ctx.TCP.Conns (CID).Peer_FIN_Seen;
      end if;

      if App_Conns (CID).Rx_Len > 0 then
         case App_Conns (CID).Role is
            when Port_Data_Plain =>
               Process_Plain_RESP_Stream (Inst, CID, Now_Ticks);
            when Port_Mgmt_Signed =>
               Process_Signed_Mgmt_Stream (Inst, Mgmt, CID);
            when Port_Data_AEAD =>
               Process_AEAD_Encrypted_Stream (Inst, CID, Now_Ticks, Abort_Close);
            when Port_Unknown =>
               App_Conns (CID).Rx_Len := 0;
         end case;
      end if;

      if Abort_Close then
         NCTCP.Close
            (Net_Ctx.TCP, Net_Ctx.Config, CID, Now_Ms,
             Close_Frame, Close_Len, Has_Close, St);
         if Has_Close and then Close_Len > 0 then
            Send_NC_Frame_On_NIC (Close_Frame, Close_Len);
         end if;
         Release_App_Conn (Inst, CID);
         return;
      end if;

      Flush_Conn_TX (CID, Now_Ms);

      if (EOF_Seen or else Net_Ctx.TCP.Conns (CID).State = NCTCP.TCP_Close_Wait)
        and then App_Conns (CID).Rx_Len = 0
        and then App_Conns (CID).Tx_Len = 0
        and then Net_Ctx.TCP.Conns (CID).State = NCTCP.TCP_Close_Wait
      then
         NCTCP.Close
           (Net_Ctx.TCP, Net_Ctx.Config, CID, Now_Ms,
            Close_Frame, Close_Len, Has_Close, St);
         if Has_Close and then Close_Len > 0 then
            Send_NC_Frame_On_NIC (Close_Frame, Close_Len);
         end if;
         Release_App_Conn (Inst, CID);
      end if;
   end Service_Connection_Data;

   ---------------------------------------------------------------------------
   --  Main Packet Poll & Verified RFC 9293 Timer Sweep                     --
   ---------------------------------------------------------------------------
   procedure Poll_And_Process_Packet
     (Inst      : aliased in out NakedKV_Instance;
      Mgmt      : in out Mgmt_State;
      Now_Ticks : Tick_Type;
      Did_Work  : out Boolean)
   is
      use type NCStk.Network_Event_Kind;
      Raw_Rx    : Byte_Array (1 .. Max_Eth_Frame_Size);
      Rx_Len    : Natural;
      Got_Frame : Boolean;
      NC_Rx     : NCNet.Frame_Buffer := (others => 0);
      NC_Tx     : NCNet.Frame_Buffer;
      Tx_Len    : NCNet.Frame_Length;
      Has_Tx    : Boolean;
      Ev        : NCStk.Network_Event;
      Now_Ms    : constant NC.Word_64 := NC.Word_64 (Now_Ticks);
   begin
      Did_Work := False;
      NIC_Poll_Receive_Frame (Raw_Rx, Rx_Len, Got_Frame);

      if Got_Frame and then Rx_Len > 0 and then Rx_Len <= NCNet.Max_Frame_Bytes then
         declare
            RSS_Q : RSS_Queue_ID;
         begin
            Steer_Frame (Global_RSS, Raw_Rx (1 .. Rx_Len), Rx_Len, RSS_Q);
            pragma Unreferenced (RSS_Q);
         end;

         Did_Work := True;
         for I in 1 .. Rx_Len loop
            NC_Rx (I) := Raw_Rx (I);
         end loop;

         NCStk.Process_Inbound_Frame
           (Ctx      => Net_Ctx,
            Rx_Frame => NC_Rx,
            Rx_Len   => Rx_Len,
            Now_Ms   => Now_Ms,
            Tx_Frame => NC_Tx,
            Tx_Len   => Tx_Len,
            Has_Tx   => Has_Tx,
            Event    => Ev);

         if Has_Tx and then Tx_Len > 0 then
            Send_NC_Frame_On_NIC (NC_Tx, Tx_Len);
         end if;

         if Ev.Kind = NCStk.Event_TCP_Activity
           and then Ev.TCP_Conn /= NCTCP.No_Connection
         then
            Service_Connection_Data (Inst, Mgmt, Ev.TCP_Conn, Now_Ticks);
            if App_Conns (Ev.TCP_Conn).Bound
              and then (App_Conns (Ev.TCP_Conn).Rx_Len > 0
                        or else App_Conns (Ev.TCP_Conn).Tx_Len > 0)
            then
               Track_Pending_CID (Ev.TCP_Conn);
            end if;
         end if;
      end if;

      --  O(active) drain of only connections with pending pipelined RX/TX
      if Pending_Count > 0 and then Did_Work then
         declare
            Idx : Natural := 1;
            CID : NCTCP.Connection_ID;
         begin
            while Idx <= Pending_Count loop
               if Pending_CIDs (Idx) = NCTCP.No_Connection then
                  Pending_CIDs (Idx) := Pending_CIDs (Pending_Count);
                  Pending_CIDs (Pending_Count) := NCTCP.No_Connection;
                  Pending_Count := Pending_Count - 1;
               else
                  CID := Pending_CIDs (Idx);
                  Sync_Conn_Lifecycle (Inst, CID);
                  if App_Conns (CID).Bound then
                     if App_Conns (CID).Tx_Len > 0 then
                        Flush_Conn_TX (CID, Now_Ms);
                     end if;
                     if App_Conns (CID).Rx_Len > 0 and then App_Conns (CID).Tx_Len = 0 then
                        Did_Work := True;
                        Service_Connection_Data (Inst, Mgmt, CID, Now_Ticks);
                     end if;
                  end if;
                  if not App_Conns (CID).Bound
                    or else (App_Conns (CID).Rx_Len = 0 and then App_Conns (CID).Tx_Len = 0)
                  then
                     Pending_CIDs (Idx) := Pending_CIDs (Pending_Count);
                     Pending_CIDs (Pending_Count) := NCTCP.No_Connection;
                     Pending_Count := Pending_Count - 1;
                  else
                     Idx := Idx + 1;
                  end if;
               end if;
            end loop;
         end;
      end if;
   end Poll_And_Process_Packet;

   procedure Init_RSS_Steering
     (Detected_Queues : Positive;
      Online_Cores    : Positive;
      HW_MultiQueue   : Boolean)
   is
   begin
      Init_RSS (Global_RSS, Detected_Queues, Online_Cores, HW_MultiQueue);
   end Init_RSS_Steering;

   function RSS_Active_Queues return Positive is
   begin
      return Positive (Global_RSS.Active_Queues);
   end RSS_Active_Queues;

   function RSS_HW_MultiQueue return Boolean is
   begin
      return Global_RSS.HW_MultiQueue;
   end RSS_HW_MultiQueue;

   function RSS_Queue_Owner_Core (Q : Natural) return Natural is
   begin
      if Q in RSS_Queue_ID then
         return Global_RSS.Queues (Q).Owner_Core;
      end if;
      return 0;
   end RSS_Queue_Owner_Core;

   function RSS_Queue_Packets (Q : Natural) return Unsigned_64 is
   begin
      if Q in RSS_Queue_ID then
         return Global_RSS.Queues (Q).Packets_Steered;
      end if;
      return 0;
   end RSS_Queue_Packets;

   function RSS_Queue_TCP_Packets (Q : Natural) return Unsigned_64 is
   begin
      if Q in RSS_Queue_ID then
         return Global_RSS.Queues (Q).TCP_Packets;
      end if;
      return 0;
   end RSS_Queue_TCP_Packets;

   procedure Sweep_Network_Timers
     (Inst      : in out NakedKV_Instance;
      Now_Ticks : Tick_Type)
   is
      Out_Frame : NCNet.Frame_Buffer;
      Out_Len   : NCNet.Frame_Length;
      Has_Retx  : Boolean;
   begin
      NCTCP.Sweep_Timers
        (Eng            => Net_Ctx.TCP,
         Cfg            => Net_Ctx.Config,
         Now_Ms         => NC.Word_64 (Now_Ticks),
         Out_Frame      => Out_Frame,
         Out_Len        => Out_Len,
         Has_Retransmit => Has_Retx);
      if Has_Retx and then Out_Len > 0 then
         Send_NC_Frame_On_NIC (Out_Frame, Out_Len);
      end if;

      --  O(active): sync all tracked/pending connections immediately (reverse
      --  iteration keeps swap-remove inside Release_App_Conn safe).
      declare
         I : Natural := Pending_Count;
      begin
         while I >= 1 loop
            if I <= Pending_Count then
               declare
                  CID : constant NCTCP.Optional_Conn := Pending_CIDs (I);
               begin
                  if CID /= NCTCP.No_Connection then
                     Sync_Conn_Lifecycle (Inst, CID);
                  end if;
               end;
            end if;
            I := I - 1;
         end loop;
      end;

      --  Amortized background sweep (1,024 slots / 50 ms = ~0.01 ms) so idle
      --  sockets outside Pending_CIDs are still reclaimed with no latency spike.
      for Step in 1 .. 1_024 loop
         pragma Unreferenced (Step);
         if App_Conns (Sweep_Cursor).Bound then
            Sync_Conn_Lifecycle (Inst, Sweep_Cursor);
         end if;
         if Sweep_Cursor = NCTCP.Connection_ID'Last then
            Sweep_Cursor := 1;
         else
            Sweep_Cursor := Sweep_Cursor + 1;
         end if;
      end loop;
   end Sweep_Network_Timers;

   function Active_TCP_Count return Natural is (Net_Ctx.TCP.Active_Count);
   function Half_Open_TCP_Count return Natural is (Net_Ctx.TCP.Half_Open_Count);
   function Max_TCP_Count return Natural is (Effective_Max_Conns);

   procedure Set_Effective_Max_Conns (Limit : Positive) is
   begin
      if Limit <= NCTCP.Max_TCP_Connections then
         Effective_Max_Conns := Limit;
      else
         Effective_Max_Conns := NCTCP.Max_TCP_Connections;
      end if;
   end Set_Effective_Max_Conns;

   function App_Buf_In_Use return Natural is
      Cnt : Natural := 0;
   begin
      for S in App_Buf_Index loop
         if App_Buf_Used (S) then
            Cnt := Cnt + 1;
         end if;
      end loop;
      return Cnt;
   end App_Buf_In_Use;

   function App_Sess_In_Use return Natural is
      Cnt : Natural := 0;
   begin
      for S in App_Sess_Index loop
         if App_Sess_Used (S) then
            Cnt := Cnt + 1;
         end if;
      end loop;
      return Cnt;
   end App_Sess_In_Use;

end NakedKV_Bare_Net;
