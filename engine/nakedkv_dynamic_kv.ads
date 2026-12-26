------------------------------------------------------------------------------
--  NakedKV_Dynamic_KV — Chunked-Slab Dynamic Multi-Tenant KV Store         --
--                                                                          --
--  Zero heap, zero malloc, O(1) SET/GET/DEL, 100% SPARK_Mode => On.        --
--  Built directly on NakedKV_Chunk_Slab:                                   --
--    * Any tenant can store any unique key dynamically on demand           --
--      (up to 262,144 keys per arena; 0 chunks / 0 B allocated when idle). --
--    * Strict (Tenant_ID, Key) isolation: identical keys in different      --
--      tenants never collide, leak, or overwrite each other.               --
--    * Empty chunks are automatically reclaimed back to available RAM      --
--      immediately on DEL.                                                 --
------------------------------------------------------------------------------
pragma SPARK_Mode (On);

with Interfaces;         use Interfaces;
with NakedKV_Types;      use NakedKV_Types;
with NakedKV_Chunk_Slab; use NakedKV_Chunk_Slab;

package NakedKV_Dynamic_KV is
   pragma Pure;

   KV_Hash_Size : constant := 524_288; -- 2^19, ~50% max load @ 262K keys
   KV_Hash_Mask : constant Unsigned_32 := KV_Hash_Size - 1;
   subtype KV_Hash_Index is Natural range 0 .. KV_Hash_Size - 1;

   type KV_Entry is record
      Occupied : Boolean       := False;
      Tenant   : Opt_Tenant_ID := No_Tenant;
      Key      : Key_Type      := (Len => 1, Bytes => (others => 0));
      Val      : Value_Type    := (Len => 0, Bytes => (others => 0));
   end record;

   type KV_Chunk_Data is array (Local_Index) of KV_Entry;
   type KV_Data_Table is array (Chunk_Index) of KV_Chunk_Data;

   type Bucket_State is (Bucket_Empty, Bucket_Used, Bucket_Tombstone);

   type KV_Bucket is record
      State  : Bucket_State := Bucket_Empty;
      Handle : Slab_Handle  := Null_Handle;
   end record;

   type KV_Hash_Table is array (KV_Hash_Index) of KV_Bucket;

   type Dynamic_KV_Store is record
      Slab    : Chunk_Slab_Allocator;
      Data    : KV_Data_Table := (others => (others => (others => <>)));
      Buckets : KV_Hash_Table := (others => (others => <>));
   end record;

   function KV_Ready (S : Dynamic_KV_Store) return Boolean is
     (Slab_Well_Formed (S.Slab) and then S.Slab.Initialized);

   function Used_Keys (S : Dynamic_KV_Store) return Natural is
     (S.Slab.Active_Slots);

   function Allocated_KV_Chunks (S : Dynamic_KV_Store) return Chunk_Count_Type is
     (S.Slab.Alloc_Chunks);

   function Allocated_KV_Bytes (S : Dynamic_KV_Store) return Unsigned_64 is
     (Allocated_Bytes (S.Slab));

   function Available_KV_Bytes (S : Dynamic_KV_Store) return Unsigned_64 is
     (Available_Bytes (S.Slab));

   procedure Init_Store
     (S         : out Dynamic_KV_Store;
      Max_RAM_B : Unsigned_64)
     with Post => KV_Ready (S)
                  and then Used_Keys (S) = 0
                  and then Allocated_KV_Chunks (S) = 0;

   procedure Put
     (S       : in out Dynamic_KV_Store;
      Tenant  : Tenant_ID;
      Key     : Key_Type;
      Val     : Value_Type;
      Created : out Boolean;
      Ok      : out Boolean)
     with Pre  => KV_Ready (S),
          Post => KV_Ready (S);

   procedure Get
     (S      : Dynamic_KV_Store;
      Tenant : Tenant_ID;
      Key    : Key_Type;
      Val    : out Value_Type;
      Found  : out Boolean)
     with Pre => KV_Ready (S);

   procedure Del
     (S       : in out Dynamic_KV_Store;
      Tenant  : Tenant_ID;
      Key     : Key_Type;
      Deleted : out Boolean)
     with Pre  => KV_Ready (S),
          Post => KV_Ready (S);

end NakedKV_Dynamic_KV;
