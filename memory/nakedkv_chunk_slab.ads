------------------------------------------------------------------------------
--  NakedKV_Chunk_Slab — SPARK-Safe Two-Level Chunked Slab Allocator        --
--                                                                          --
--  Zero heap, zero malloc, zero fragmentation, O(1) alloc/free/lookup.     --
--    * Level 1: compact root directory (Max_Chunks descriptors).           --
--    * Level 2: fixed-size typed chunks allocated ON DEMAND from physical  --
--               RAM and automatically reclaimed when Active_Count = 0.     --
--    * Generation-tagged handles mathematically prevent use-after-free     --
--      and double-free across chunk reuse and cross-tenant recycling.      --
------------------------------------------------------------------------------
pragma SPARK_Mode (On);

with Interfaces;    use Interfaces;
with NakedKV_Types; use NakedKV_Types;

package NakedKV_Chunk_Slab is
   pragma Pure;

   --  Two-level geometry: 256 chunks x 1,024 slots = 262,144 dynamic slots
   --  per allocator instance (O(1) shift/mask addressing).
   Max_Chunks      : constant := 256;
   Slots_Per_Chunk : constant := 1_024;
   Chunk_Shift     : constant := 10;
   Chunk_Mask      : constant := Slots_Per_Chunk - 1;
   No_Free_Slot    : constant := Slots_Per_Chunk;

   subtype Chunk_Index      is Natural range 0 .. Max_Chunks - 1;
   subtype Chunk_Count_Type is Natural range 0 .. Max_Chunks;
   subtype Local_Index      is Natural range 0 .. Slots_Per_Chunk - 1;
   subtype Local_Count_Type is Natural range 0 .. Slots_Per_Chunk;
   subtype Opt_Local_Index  is Natural range 0 .. No_Free_Slot;
   subtype Global_Slot_ID   is Natural range 0 .. Max_Chunks * Slots_Per_Chunk - 1;

   --  Opaque, generation-tagged handle (immune to UAF & double-free).
   type Slab_Handle is record
      Valid      : Boolean     := False;
      Chunk_Idx  : Chunk_Index := 0;
      Local_Idx  : Local_Index := 0;
      Generation : Unsigned_32 := 0;
   end record;

   Null_Handle : constant Slab_Handle :=
     (Valid      => False,
      Chunk_Idx  => 0,
      Local_Idx  => 0,
      Generation => 0);

   function Encode_Slot_ID (H : Slab_Handle) return Global_Slot_ID is
     (H.Chunk_Idx * Slots_Per_Chunk + H.Local_Idx)
     with Pre => H.Valid;

   --  Compact per-slot metadata stored inside each allocated chunk.
   type Slot_Meta is record
      In_Use     : Boolean         := False;
      Owner      : Opt_Tenant_ID   := No_Tenant;
      Generation : Unsigned_32     := 1;
      Next_Free  : Opt_Local_Index := No_Free_Slot;
   end record;

   type Chunk_Slot_Meta is array (Local_Index) of Slot_Meta;

   --  Level-1 directory descriptor for one chunk.
   type Chunk_Dir_Entry is record
      Allocated    : Boolean          := False;
      Active_Count : Local_Count_Type := 0;
      Free_Head    : Opt_Local_Index  := No_Free_Slot;
      Chunk_Gen    : Unsigned_32      := 1;
   end record;

   type Chunk_Dir_Array  is array (Chunk_Index) of Chunk_Dir_Entry;
   type Chunk_Meta_Array is array (Chunk_Index) of Chunk_Slot_Meta;

   --  Two-level chunked slab allocator state.
   type Chunk_Slab_Allocator is record
      Initialized   : Boolean          := False;
      Slot_Bytes    : Positive         := 128;
      Max_Chunks_OK : Chunk_Count_Type := Max_Chunks;
      Alloc_Chunks  : Chunk_Count_Type := 0;
      Active_Slots  : Natural          := 0;
      Peak_Chunks   : Chunk_Count_Type := 0;
      Peak_Slots    : Natural          := 0;
      Total_Allocs  : Unsigned_64      := 0;
      Total_Frees   : Unsigned_64      := 0;
      Reclaimed     : Unsigned_64      := 0;
      Dir           : Chunk_Dir_Array  := (others => (others => <>));
      Meta          : Chunk_Meta_Array := (others => (others => <>));
   end record;

   function Slab_Well_Formed (A : Chunk_Slab_Allocator) return Boolean is
     (A.Alloc_Chunks <= A.Max_Chunks_OK
      and then A.Max_Chunks_OK <= Max_Chunks
      and then A.Active_Slots <= A.Alloc_Chunks * Slots_Per_Chunk
      and then A.Peak_Chunks <= A.Max_Chunks_OK
      and then (for all C in Chunk_Index =>
                  (if not A.Dir (C).Allocated then
                     A.Dir (C).Active_Count = 0)));

   function Chunk_Bytes (A : Chunk_Slab_Allocator) return Unsigned_64 is
     (Unsigned_64 (A.Slot_Bytes) * Unsigned_64 (Slots_Per_Chunk));

   function Allocated_Bytes (A : Chunk_Slab_Allocator) return Unsigned_64 is
     (Unsigned_64 (A.Alloc_Chunks) * Chunk_Bytes (A));

   function Capacity_Bytes (A : Chunk_Slab_Allocator) return Unsigned_64 is
     (Unsigned_64 (A.Max_Chunks_OK) * Chunk_Bytes (A));

   function Available_Bytes (A : Chunk_Slab_Allocator) return Unsigned_64 is
     (if Capacity_Bytes (A) >= Allocated_Bytes (A) then
        Capacity_Bytes (A) - Allocated_Bytes (A)
      else
        0);

   function Active_Bytes (A : Chunk_Slab_Allocator) return Unsigned_64 is
     (Unsigned_64 (A.Active_Slots) * Unsigned_64 (A.Slot_Bytes));

   function Is_Valid_Handle
     (A : Chunk_Slab_Allocator;
      H : Slab_Handle) return Boolean
   is
     (A.Initialized
      and then H.Valid
      and then A.Dir (H.Chunk_Idx).Allocated
      and then A.Meta (H.Chunk_Idx) (H.Local_Idx).In_Use
      and then A.Meta (H.Chunk_Idx) (H.Local_Idx).Generation = H.Generation);

   function Slot_Owner
     (A : Chunk_Slab_Allocator;
      H : Slab_Handle) return Opt_Tenant_ID
   is
     (A.Meta (H.Chunk_Idx) (H.Local_Idx).Owner)
     with Pre => Is_Valid_Handle (A, H);

   --  Initialize empty slab allocator (0 chunks allocated -> 0 bytes used).
   procedure Init_Slab
     (A          : out Chunk_Slab_Allocator;
      Slot_Bytes : Positive;
      Max_RAM_B  : Unsigned_64)
     with Pre  => Slot_Bytes <= 4_096,
          Post => Slab_Well_Formed (A)
                  and then A.Initialized
                  and then A.Alloc_Chunks = 0
                  and then A.Active_Slots = 0;

   --  O(1) slot allocation (grows a new chunk on demand only when needed).
   procedure Alloc_Slot
     (A      : in out Chunk_Slab_Allocator;
      Owner  : Opt_Tenant_ID;
      Handle : out Slab_Handle;
      Ok     : out Boolean)
     with Pre  => Slab_Well_Formed (A) and then A.Initialized,
          Post => Slab_Well_Formed (A)
                  and then A.Initialized
                  and then (if Ok then
                               Is_Valid_Handle (A, Handle)
                               and then A.Active_Slots = A'Old.Active_Slots + 1
                            else
                               not Handle.Valid
                               and then A.Active_Slots = A'Old.Active_Slots);

   --  O(1) generation-checked slot free (auto-reclaims chunk when empty).
   procedure Free_Slot
     (A      : in out Chunk_Slab_Allocator;
      Handle : Slab_Handle;
      Freed  : out Boolean)
     with Pre  => Slab_Well_Formed (A) and then A.Initialized,
          Post => Slab_Well_Formed (A)
                  and then A.Initialized
                  and then (if Freed then
                               not Is_Valid_Handle (A, Handle)
                               and then A.Active_Slots + 1 = A'Old.Active_Slots
                            else
                               A.Active_Slots = A'Old.Active_Slots);

end NakedKV_Chunk_Slab;
