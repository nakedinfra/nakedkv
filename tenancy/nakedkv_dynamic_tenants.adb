------------------------------------------------------------------------------
--  NakedKV_Dynamic_Tenants — Body (100% SPARK_Mode => On, Lazy O(1))       --
------------------------------------------------------------------------------
pragma SPARK_Mode (On);

package body NakedKV_Dynamic_Tenants is

   Tenant_Record_Bytes : constant Positive := 128;

   procedure Init_Registry
     (R         : out Dynamic_Tenant_Registry;
      Max_RAM_B : Unsigned_64)
   is
   begin
      Init_Slab (R.Slab, Slot_Bytes => Tenant_Record_Bytes, Max_RAM_B => Max_RAM_B);
      for C in Chunk_Index loop
         for L in Local_Index loop
            R.Data (C) (L).Active             := False;
            R.Data (C) (L).Quota_Slots        := 0;
            R.Data (C) (L).Charged_Slots      := 0;
            R.Data (C) (L).Max_Connections    := 64;
            R.Data (C) (L).Active_Connections := 0;
            R.Data (C) (L).Rate_Tokens        := 10_000;
            R.Data (C) (L).Rate_Burst_Cap     := 10_000;
            R.Data (C) (L).Refill_Per_Sec     := 200_000;
            R.Data (C) (L).Last_Refill_Ms     := 0;
         end loop;
      end loop;
      R.Reserved_KV   := 0;
      R.Total_Charged := 0;
   end Init_Registry;

   procedure Provision_Tenant
     (R              : in out Dynamic_Tenant_Registry;
      Quota_Slots    : Natural;
      Max_Conns      : Natural;
      Rate_Burst     : Unsigned_64;
      Refill_Per_Sec : Unsigned_64;
      Now_Ms         : Unsigned_64;
      Handle         : out Slab_Handle;
      Ok             : out Boolean)
   is
   begin
      Alloc_Slot (R.Slab, Owner => No_Tenant, Handle => Handle, Ok => Ok);
      if not Ok then
         return;
      end if;

      R.Data (Handle.Chunk_Idx) (Handle.Local_Idx) :=
        (Active             => True,
         Quota_Slots        => Quota_Slots,
         Charged_Slots      => 0,
         Max_Connections    => Max_Conns,
         Active_Connections => 0,
         Rate_Tokens        => Rate_Burst,
         Rate_Burst_Cap     => Rate_Burst,
         Refill_Per_Sec     => Refill_Per_Sec,
         Last_Refill_Ms     => Now_Ms);

      if R.Reserved_KV <= Unsigned_64'Last - Unsigned_64 (Quota_Slots) then
         R.Reserved_KV := R.Reserved_KV + Unsigned_64 (Quota_Slots);
      end if;
   end Provision_Tenant;

   procedure Delete_Tenant
     (R       : in out Dynamic_Tenant_Registry;
      Handle  : Slab_Handle;
      Deleted : out Boolean)
   is
      C : constant Chunk_Index := Handle.Chunk_Idx;
      L : constant Local_Index := Handle.Local_Idx;
   begin
      Deleted := False;
      if not Is_Valid_Tenant (R, Handle) then
         return;
      end if;

      declare
         Q : constant Unsigned_64 := Unsigned_64 (R.Data (C) (L).Quota_Slots);
         U : constant Unsigned_64 := Unsigned_64 (R.Data (C) (L).Charged_Slots);
      begin
         if R.Reserved_KV >= Q then
            R.Reserved_KV := R.Reserved_KV - Q;
         else
            R.Reserved_KV := 0;
         end if;
         if R.Total_Charged >= U then
            R.Total_Charged := R.Total_Charged - U;
         else
            R.Total_Charged := 0;
         end if;
      end;

      R.Data (C) (L) := (others => <>);
      Free_Slot (R.Slab, Handle, Deleted);
   end Delete_Tenant;

   procedure Charge_KV_Slot
     (R       : in out Dynamic_Tenant_Registry;
      Handle  : Slab_Handle;
      Allowed : out Boolean)
   is
      C : constant Chunk_Index := Handle.Chunk_Idx;
      L : constant Local_Index := Handle.Local_Idx;
   begin
      Allowed := False;
      if not Is_Valid_Tenant (R, Handle) then
         return;
      end if;
      if R.Data (C) (L).Charged_Slots >= R.Data (C) (L).Quota_Slots then
         return;
      end if;
      if R.Data (C) (L).Charged_Slots < Natural'Last then
         R.Data (C) (L).Charged_Slots := R.Data (C) (L).Charged_Slots + 1;
         if R.Total_Charged < Unsigned_64'Last then
            R.Total_Charged := R.Total_Charged + 1;
         end if;
         Allowed := True;
      end if;
   end Charge_KV_Slot;

   procedure Release_KV_Slot
     (R      : in out Dynamic_Tenant_Registry;
      Handle : Slab_Handle)
   is
      C : constant Chunk_Index := Handle.Chunk_Idx;
      L : constant Local_Index := Handle.Local_Idx;
   begin
      if not Is_Valid_Tenant (R, Handle) then
         return;
      end if;
      if R.Data (C) (L).Charged_Slots > 0 then
         R.Data (C) (L).Charged_Slots := R.Data (C) (L).Charged_Slots - 1;
         if R.Total_Charged > 0 then
            R.Total_Charged := R.Total_Charged - 1;
         end if;
      end if;
   end Release_KV_Slot;

   procedure Check_And_Consume_Rate
     (R       : in out Dynamic_Tenant_Registry;
      Handle  : Slab_Handle;
      Now_Ms  : Unsigned_64;
      Cost    : Unsigned_64;
      Allowed : out Boolean)
   is
      C : constant Chunk_Index := Handle.Chunk_Idx;
      L : constant Local_Index := Handle.Local_Idx;
   begin
      Allowed := False;
      if not Is_Valid_Tenant (R, Handle) then
         return;
      end if;

      --  Lazy O(1) timestamp-delta refill (eliminates any periodic tenant scan).
      if Now_Ms > R.Data (C) (L).Last_Refill_Ms then
         declare
            Dt_Ms : constant Unsigned_64 := Now_Ms - R.Data (C) (L).Last_Refill_Ms;
            Rate  : constant Unsigned_64 := R.Data (C) (L).Refill_Per_Sec;
            Add   : Unsigned_64 := 0;
         begin
            if Rate > 0 and then Dt_Ms <= Unsigned_64'Last / Rate then
               Add := (Dt_Ms * Rate) / 1_000;
            elsif Rate > 0 then
               Add := R.Data (C) (L).Rate_Burst_Cap;
            end if;
            if Add > 0 then
               if R.Data (C) (L).Rate_Burst_Cap - R.Data (C) (L).Rate_Tokens <= Add then
                  R.Data (C) (L).Rate_Tokens := R.Data (C) (L).Rate_Burst_Cap;
               else
                  R.Data (C) (L).Rate_Tokens := R.Data (C) (L).Rate_Tokens + Add;
               end if;
               R.Data (C) (L).Last_Refill_Ms := Now_Ms;
            end if;
         end;
      end if;

      if R.Data (C) (L).Rate_Tokens >= Cost then
         R.Data (C) (L).Rate_Tokens := R.Data (C) (L).Rate_Tokens - Cost;
         Allowed := True;
      end if;
   end Check_And_Consume_Rate;

end NakedKV_Dynamic_Tenants;
