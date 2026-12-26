------------------------------------------------------------------------------
--  NakedKV_Chunk_Slab — Adapter Body delegating to NakedCore.Memory        --
------------------------------------------------------------------------------
pragma SPARK_Mode (On);

package body NakedKV_Chunk_Slab is

   procedure Alloc_Slot
     (A      : in out Chunk_Slab_Allocator;
      Owner  : Opt_Tenant_ID;
      Handle : out Slab_Handle;
      Ok     : out Boolean)
   is
   begin
      Core_Slab.Alloc_Slot
        (A      => A,
         Owner  => Core_Slab.Owner_ID (Owner),
         Handle => Handle,
         Ok     => Ok);
   end Alloc_Slot;

end NakedKV_Chunk_Slab;
