with Ada.Text_IO;             use Ada.Text_IO;
with Interfaces;              use Interfaces;
with NakedKV_Chunk_Slab;      use NakedKV_Chunk_Slab;
with NakedKV_Dynamic_Tenants; use NakedKV_Dynamic_Tenants;

procedure Test_Dynamic_Tenants is
   type Reg_Ptr is access Dynamic_Tenant_Registry;
   Reg     : constant Reg_Ptr := new Dynamic_Tenant_Registry;
   Handles : array (1 .. 3_000) of Slab_Handle;
   Ok      : Boolean;
   Allowed : Boolean;
   Deleted : Boolean;
begin
   Init_Registry (Reg.all, Max_RAM_B => 64 * 1024 * 1024);
   pragma Assert (Active_Tenant_Count (Reg.all) = 0);
   pragma Assert (Allocated_Tenant_Chunks (Reg.all) = 0);
   Put_Line ("[PASS] Init: 0 dynamic tenants, 0 chunks allocated");

   --  Provision 3,000 isolated tenants across 3 chunks
   for I in Handles'Range loop
      Provision_Tenant
        (Reg.all,
         Quota_Slots    => 4,
         Max_Conns      => 16,
         Rate_Burst     => 10,
         Refill_Per_Sec => 100,
         Now_Ms         => 1_000,
         Handle         => Handles (I),
         Ok             => Ok);
      pragma Assert (Ok);
   end loop;
   pragma Assert (Active_Tenant_Count (Reg.all) = 3_000);
   pragma Assert (Allocated_Tenant_Chunks (Reg.all) = 3);
   pragma Assert (Reg.Reserved_KV = 12_000);
   Put_Line ("[PASS] Grow: 3,000 isolated tenants across 3 dynamic chunks");

   --  Quota isolation on tenant 1 never affects tenant 2
   for K in 1 .. 4 loop
      pragma Unreferenced (K);
      Charge_KV_Slot (Reg.all, Handles (1), Allowed);
      pragma Assert (Allowed);
   end loop;
   Charge_KV_Slot (Reg.all, Handles (1), Allowed);
   pragma Assert (not Allowed);
   Charge_KV_Slot (Reg.all, Handles (2), Allowed);
   pragma Assert (Allowed);
   Release_KV_Slot (Reg.all, Handles (1));
   Charge_KV_Slot (Reg.all, Handles (1), Allowed);
   pragma Assert (Allowed);
   Put_Line ("[PASS] Isolation: tenant 1 quota full never blocked tenant 2");

   --  Lazy O(1) rate refill (no periodic loop)
   Check_And_Consume_Rate (Reg.all, Handles (1), 1_000, 10, Allowed);
   pragma Assert (Allowed);
   Check_And_Consume_Rate (Reg.all, Handles (1), 1_000, 1, Allowed);
   pragma Assert (not Allowed);
   Check_And_Consume_Rate (Reg.all, Handles (1), 1_100, 10, Allowed);
   pragma Assert (Allowed);
   Put_Line ("[PASS] Lazy refill: +10 tokens restored in 100 ms delta (O(1))");

   --  Delete all 3,000 tenants -> auto-reclaim all 3 chunks back to 0
   for I in Handles'Range loop
      Delete_Tenant (Reg.all, Handles (I), Deleted);
      pragma Assert (Deleted);
      pragma Assert (not Is_Valid_Tenant (Reg.all, Handles (I)));
   end loop;
   pragma Assert (Active_Tenant_Count (Reg.all) = 0);
   pragma Assert (Allocated_Tenant_Chunks (Reg.all) = 0);
   pragma Assert (Reg.Reserved_KV = 0);
   Put_Line ("[PASS] Shrink: all 3,000 tenants deleted, 3/3 chunks reclaimed -> 0 B");
   Put_Line ("=== DYNAMIC TENANTS TEST: ALL PASS ===");
end Test_Dynamic_Tenants;
