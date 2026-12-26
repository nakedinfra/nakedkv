------------------------------------------------------------------------------
--  NakedKV_Chunk_Slab — Thin SPARK-Safe Adapter over NakedCore.Memory      --
--                                                                          --
--  All two-level chunked slab logic lives in NakedCore.Memory.Chunk_Slab   --
--  so NakedKV, NakedWebSocket, and future zero-OS appliances share the     --
--  exact same verified allocator with zero duplication.                    --
------------------------------------------------------------------------------
pragma SPARK_Mode (On);

with Interfaces;                  use Interfaces;
with NakedKV_Types;               use NakedKV_Types;
with NakedCore.Memory.Chunk_Slab;

package NakedKV_Chunk_Slab is
   pragma Pure;

   package Core_Slab renames NakedCore.Memory.Chunk_Slab;

   Max_Chunks      : constant := Core_Slab.Max_Chunks;
   Slots_Per_Chunk : constant := Core_Slab.Slots_Per_Chunk;
   Chunk_Shift     : constant := Core_Slab.Chunk_Shift;
   Chunk_Mask      : constant := Core_Slab.Chunk_Mask;
   No_Free_Slot    : constant := Core_Slab.No_Free_Slot;

   subtype Chunk_Index          is Core_Slab.Chunk_Index;
   subtype Chunk_Count_Type     is Core_Slab.Chunk_Count_Type;
   subtype Local_Index          is Core_Slab.Local_Index;
   subtype Local_Count_Type     is Core_Slab.Local_Count_Type;
   subtype Opt_Local_Index      is Core_Slab.Opt_Local_Index;
   subtype Global_Slot_ID       is Core_Slab.Global_Slot_ID;
   subtype Slab_Handle          is Core_Slab.Slab_Handle;
   subtype Slot_Meta            is Core_Slab.Slot_Meta;
   subtype Chunk_Slot_Meta      is Core_Slab.Chunk_Slot_Meta;
   subtype Chunk_Dir_Entry      is Core_Slab.Chunk_Dir_Entry;
   subtype Chunk_Dir_Array      is Core_Slab.Chunk_Dir_Array;
   subtype Chunk_Meta_Array     is Core_Slab.Chunk_Meta_Array;
   subtype Chunk_Slab_Allocator is Core_Slab.Chunk_Slab_Allocator;

   Null_Handle : Slab_Handle renames Core_Slab.Null_Handle;

   function Encode_Slot_ID (H : Slab_Handle) return Global_Slot_ID
     renames Core_Slab.Encode_Slot_ID;

   function Slab_Well_Formed (A : Chunk_Slab_Allocator) return Boolean
     renames Core_Slab.Slab_Well_Formed;

   function Chunk_Bytes (A : Chunk_Slab_Allocator) return Unsigned_64
     renames Core_Slab.Chunk_Bytes;

   function Allocated_Bytes (A : Chunk_Slab_Allocator) return Unsigned_64
     renames Core_Slab.Allocated_Bytes;

   function Capacity_Bytes (A : Chunk_Slab_Allocator) return Unsigned_64
     renames Core_Slab.Capacity_Bytes;

   function Available_Bytes (A : Chunk_Slab_Allocator) return Unsigned_64
     renames Core_Slab.Available_Bytes;

   function Active_Bytes (A : Chunk_Slab_Allocator) return Unsigned_64
     renames Core_Slab.Active_Bytes;

   function Is_Valid_Handle
     (A : Chunk_Slab_Allocator;
      H : Slab_Handle) return Boolean
     renames Core_Slab.Is_Valid_Handle;

   function Slot_Owner
     (A : Chunk_Slab_Allocator;
      H : Slab_Handle) return Opt_Tenant_ID
   is
     (Opt_Tenant_ID
        (if Core_Slab.Slot_Owner (A, H) <= Core_Slab.Owner_ID (Max_Tenants)
         then Core_Slab.Slot_Owner (A, H)
         else Core_Slab.No_Owner))
     with Pre => Is_Valid_Handle (A, H);

   procedure Init_Slab
     (A          : out Chunk_Slab_Allocator;
      Slot_Bytes : Positive;
      Max_RAM_B  : Unsigned_64)
     renames Core_Slab.Init_Slab;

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

   procedure Free_Slot
     (A      : in out Chunk_Slab_Allocator;
      Handle : Slab_Handle;
      Freed  : out Boolean)
     renames Core_Slab.Free_Slot;

end NakedKV_Chunk_Slab;
