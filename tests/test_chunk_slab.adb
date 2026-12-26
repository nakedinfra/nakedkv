with Ada.Text_IO;        use Ada.Text_IO;
with Interfaces;         use Interfaces;
with NakedKV_Types;      use NakedKV_Types;
with NakedKV_Chunk_Slab; use NakedKV_Chunk_Slab;

procedure Test_Chunk_Slab is
   Alloc   : Chunk_Slab_Allocator;
   Handles : array (1 .. 3_000) of Slab_Handle;
   Ok      : Boolean;
   Freed   : Boolean;
   Stale   : Slab_Handle;
   Fresh   : Slab_Handle;
begin
   Init_Slab (Alloc, Slot_Bytes => 256, Max_RAM_B => 64 * 1024 * 1024);
   pragma Assert (Alloc.Alloc_Chunks = 0);
   pragma Assert (Alloc.Active_Slots = 0);
   pragma Assert (Allocated_Bytes (Alloc) = 0);
   pragma Assert (Available_Bytes (Alloc) = Capacity_Bytes (Alloc));
   Put_Line ("[PASS] Init: 0 chunks allocated, 0 B used, 100% available");

   --  Grow dynamically across 3 chunks (1024 + 1024 + 952 = 3000 slots)
   for I in Handles'Range loop
      Alloc_Slot (Alloc, Tenant_ID (1 + (I mod 2)), Handles (I), Ok);
      pragma Assert (Ok);
      pragma Assert (Is_Valid_Handle (Alloc, Handles (I)));
   end loop;
   pragma Assert (Alloc.Alloc_Chunks = 3);
   pragma Assert (Alloc.Active_Slots = 3_000);
   pragma Assert (Allocated_Bytes (Alloc) = 3 * 1_024 * 256);
   Put_Line ("[PASS] Grow: 3000 slots -> 3 chunks allocated on demand (768 KiB)");

   --  Double-free and UAF generation-tag checks
   Stale := Handles (42);
   Free_Slot (Alloc, Stale, Freed);
   pragma Assert (Freed);
   pragma Assert (not Is_Valid_Handle (Alloc, Stale));
   Free_Slot (Alloc, Stale, Freed);
   pragma Assert (not Freed);
   Alloc_Slot (Alloc, 1, Fresh, Ok);
   pragma Assert (Ok);
   pragma Assert (Encode_Slot_ID (Fresh) = Encode_Slot_ID (Stale));
   pragma Assert (Fresh.Generation /= Stale.Generation);
   pragma Assert (not Is_Valid_Handle (Alloc, Stale));
   Free_Slot (Alloc, Stale, Freed);
   pragma Assert (not Freed);
   Handles (42) := Fresh;
   Put_Line ("[PASS] Safety: double-free & stale-handle UAF rejected via generation tag");

   --  Shrink all the way back to 0 -> all 3 chunks auto-reclaimed
   for I in Handles'Range loop
      Free_Slot (Alloc, Handles (I), Freed);
      pragma Assert (Freed);
   end loop;
   pragma Assert (Alloc.Active_Slots = 0);
   pragma Assert (Alloc.Alloc_Chunks = 0);
   pragma Assert (Alloc.Reclaimed = 3);
   pragma Assert (Allocated_Bytes (Alloc) = 0);
   pragma Assert (Available_Bytes (Alloc) = Capacity_Bytes (Alloc));
   Put_Line ("[PASS] Shrink: all 3 chunks auto-reclaimed -> 0 B used, 100% available");
   Put_Line ("=== CHUNK SLAB ALLOCATOR TEST: ALL PASS ===");
end Test_Chunk_Slab;
