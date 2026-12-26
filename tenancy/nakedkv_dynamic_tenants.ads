------------------------------------------------------------------------------
--  NakedKV_Dynamic_Tenants — Chunked-Slab Dynamic Multi-Tenant Registry    --
--                                                                          --
--  Zero heap, zero malloc, O(1) provision/lookup/delete, 100% SPARK-safe.  --
--  Built directly on NakedKV_Chunk_Slab:                                   --
--    * 0 chunks / 0 B allocated when idle; grows up to 262,144 tenants     --
--      on demand and auto-reclaims empty chunks immediately on DELETE.     --
--    * Lazy O(1) per-request token-bucket refill (no periodic O(N) sweep). --
--    * Generation-tagged Tenant_Handle prevents stale cross-tenant reuse.  --
------------------------------------------------------------------------------
pragma SPARK_Mode (On);

with Interfaces;         use Interfaces;
with NakedKV_Types;      use NakedKV_Types;
with NakedKV_Chunk_Slab; use NakedKV_Chunk_Slab;

package NakedKV_Dynamic_Tenants is
   pragma Pure;

   type Dynamic_Tenant_State is record
      Active             : Boolean     := False;
      Quota_Slots        : Natural     := 0;
      Charged_Slots      : Natural     := 0;
      Max_Connections    : Natural     := 64;
      Active_Connections : Natural     := 0;
      Rate_Tokens        : Unsigned_64 := 10_000;
      Rate_Burst_Cap     : Unsigned_64 := 10_000;
      Refill_Per_Sec     : Unsigned_64 := 200_000;
      Last_Refill_Ms     : Unsigned_64 := 0;
   end record;

   type Tenant_Chunk_Data is array (Local_Index) of Dynamic_Tenant_State;
   type Tenant_Data_Table is array (Chunk_Index) of Tenant_Chunk_Data;

   type Dynamic_Tenant_Registry is record
      Slab          : Chunk_Slab_Allocator;
      Data          : Tenant_Data_Table := (others => (others => (others => <>)));
      Reserved_KV   : Unsigned_64       := 0;
      Total_Charged : Unsigned_64       := 0;
   end record;

   function Registry_Ready (R : Dynamic_Tenant_Registry) return Boolean is
     (Slab_Well_Formed (R.Slab) and then R.Slab.Initialized);

   function Active_Tenant_Count (R : Dynamic_Tenant_Registry) return Natural is
     (R.Slab.Active_Slots);

   function Allocated_Tenant_Chunks
     (R : Dynamic_Tenant_Registry) return Chunk_Count_Type
   is
     (R.Slab.Alloc_Chunks);

   function Is_Valid_Tenant
     (R : Dynamic_Tenant_Registry;
      H : Slab_Handle) return Boolean
   is
     (Is_Valid_Handle (R.Slab, H)
      and then R.Data (H.Chunk_Idx) (H.Local_Idx).Active);

   procedure Init_Registry
     (R         : out Dynamic_Tenant_Registry;
      Max_RAM_B : Unsigned_64)
     with Post => Registry_Ready (R)
                  and then Active_Tenant_Count (R) = 0
                  and then Allocated_Tenant_Chunks (R) = 0;

   procedure Provision_Tenant
     (R              : in out Dynamic_Tenant_Registry;
      Quota_Slots    : Natural;
      Max_Conns      : Natural;
      Rate_Burst     : Unsigned_64;
      Refill_Per_Sec : Unsigned_64;
      Now_Ms         : Unsigned_64;
      Handle         : out Slab_Handle;
      Ok             : out Boolean)
     with Pre  => Registry_Ready (R),
          Post => Registry_Ready (R)
                  and then (if Ok then
                               Is_Valid_Tenant (R, Handle)
                               and then Active_Tenant_Count (R) =
                                        Active_Tenant_Count (R'Old) + 1
                            else
                               not Handle.Valid
                               and then Active_Tenant_Count (R) =
                                        Active_Tenant_Count (R'Old));

   procedure Delete_Tenant
     (R       : in out Dynamic_Tenant_Registry;
      Handle  : Slab_Handle;
      Deleted : out Boolean)
     with Pre  => Registry_Ready (R),
          Post => Registry_Ready (R)
                  and then (if Deleted then
                               not Is_Valid_Tenant (R, Handle)
                               and then Active_Tenant_Count (R) + 1 =
                                        Active_Tenant_Count (R'Old)
                            else
                               Active_Tenant_Count (R) =
                               Active_Tenant_Count (R'Old));

   procedure Charge_KV_Slot
     (R       : in out Dynamic_Tenant_Registry;
      Handle  : Slab_Handle;
      Allowed : out Boolean)
     with Pre  => Registry_Ready (R),
          Post => Registry_Ready (R);

   procedure Release_KV_Slot
     (R      : in out Dynamic_Tenant_Registry;
      Handle : Slab_Handle)
     with Pre  => Registry_Ready (R),
          Post => Registry_Ready (R);

   --  O(1) lazy timestamp-delta refill + consume (no periodic tenant loop).
   procedure Check_And_Consume_Rate
     (R       : in out Dynamic_Tenant_Registry;
      Handle  : Slab_Handle;
      Now_Ms  : Unsigned_64;
      Cost    : Unsigned_64;
      Allowed : out Boolean)
     with Pre  => Registry_Ready (R),
          Post => Registry_Ready (R);

end NakedKV_Dynamic_Tenants;
