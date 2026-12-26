with Ada.Text_IO;        use Ada.Text_IO;
with Interfaces;         use Interfaces;
with NakedKV_Types;      use NakedKV_Types;
with NakedKV_Dynamic_KV; use NakedKV_Dynamic_KV;

procedure Test_Dynamic_KV is
   type Store_Ptr is access Dynamic_KV_Store;
   Store   : constant Store_Ptr := new Dynamic_KV_Store;
   Created : Boolean;
   Ok      : Boolean;
   Found   : Boolean;
   Deleted : Boolean;
   Out_V   : Value_Type;

   function Make_K (Prefix : String; N : Natural) return Key_Type is
      Img : constant String := Natural'Image (N);
      Raw : constant String := Prefix & Img (Img'First + 1 .. Img'Last);
   begin
      return Make_Key_From_String (Raw);
   end Make_K;
begin
   Init_Store (Store.all, Max_RAM_B => 128 * 1024 * 1024);
   pragma Assert (Used_Keys (Store.all) = 0);
   pragma Assert (Allocated_KV_Chunks (Store.all) = 0);
   pragma Assert (Allocated_KV_Bytes (Store.all) = 0);
   Put_Line ("[PASS] Init: 0 keys, 0 chunks, 0 B allocated");

   --  Insert 5,000 unique keys across tenants 1 & 2 (including SAME key names!)
   for I in 0 .. 2_499 loop
      Put (Store.all, 1, Make_K ("x", I), Make_Value_From_String ("t1_val"), Created, Ok);
      pragma Assert (Ok and then Created);
      Put (Store.all, 2, Make_K ("x", I), Make_Value_From_String ("t2_val"), Created, Ok);
      pragma Assert (Ok and then Created);
   end loop;
   pragma Assert (Used_Keys (Store.all) = 5_000);
   pragma Assert (Allocated_KV_Chunks (Store.all) = 5);
   Put_Line ("[PASS] Grow: 5,000 unique keys across 2 tenants -> 5 dynamic chunks");

   --  Overwrite keeps key count and chunk count completely flat
   Put (Store.all, 1, Make_K ("x", 42), Make_Value_From_String ("t1_new"), Created, Ok);
   pragma Assert (Ok and then not Created);
   pragma Assert (Used_Keys (Store.all) = 5_000);
   pragma Assert (Allocated_KV_Chunks (Store.all) = 5);
   Get (Store.all, 1, Make_K ("x", 42), Out_V, Found);
   pragma Assert (Found and then Values_Equal (Out_V, Make_Value_From_String ("t1_new")));
   Get (Store.all, 2, Make_K ("x", 42), Out_V, Found);
   pragma Assert (Found and then Values_Equal (Out_V, Make_Value_From_String ("t2_val")));
   Put_Line ("[PASS] Isolation + overwrite: T1/T2 same key 'x42' stay strictly separate");

   --  Delete all 5,000 keys -> all 5 chunks auto-reclaimed back to 0 B
   for I in 0 .. 2_499 loop
      Del (Store.all, 1, Make_K ("x", I), Deleted);
      pragma Assert (Deleted);
      Del (Store.all, 2, Make_K ("x", I), Deleted);
      pragma Assert (Deleted);
   end loop;
   pragma Assert (Used_Keys (Store.all) = 0);
   pragma Assert (Allocated_KV_Chunks (Store.all) = 0);
   pragma Assert (Allocated_KV_Bytes (Store.all) = 0);
   pragma Assert (Available_KV_Bytes (Store.all) =
                  Unsigned_64 (Store.all.Slab.Max_Chunks_OK) *
                  Unsigned_64 (Store.all.Slab.Slot_Bytes) * 1_024);
   Put_Line ("[PASS] Shrink: all 5,000 keys deleted -> 5/5 chunks reclaimed, 0 B used");
   Put_Line ("=== DYNAMIC MULTI-TENANT KV TEST: ALL PASS ===");
end Test_Dynamic_KV;
