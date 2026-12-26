------------------------------------------------------------------------------
--  NakedKV_TCB_Arena — Boot-Sized Dynamic Per-Connection TCB Slab Arena    --
--  Maps dedicated physical RAM above the 16 MiB boot W^X region (no heap,  --
--  no malloc/free, zero fragmentation). Sized from Usable_RAM_Bytes:       --
--    < 512 MiB ->   4,096 slots (~0.5 MiB)                                 --
--    <   2 GiB ->  16,384 slots (~2.0 MiB)                                 --
--    <   8 GiB ->  65,536 slots (~8.0 MiB)                                 --
--    >=  8 GiB -> 131,072 slots (~16.0 MiB, 0.07% of 24 GiB RAM)           --
--  O(1) freelist alloc/free + O(1) intrusive doubly-linked active list.    --
------------------------------------------------------------------------------
with Interfaces; use Interfaces;

package NakedKV_TCB_Arena is

   Max_Arena_Capacity : constant := 1_048_576;
   subtype TCB_Slot_ID is Natural range 0 .. Max_Arena_Capacity;
   No_TCB_Slot : constant TCB_Slot_ID := 0;

   --  Compact 128-byte cache-friendly TCB record (RX/TX buffers live in shared pools)
   type Compact_TCB is record
      In_Use           : Boolean     := False;
      State_Code       : Unsigned_8  := 0;
      Owner_Core       : Unsigned_8  := 0;
      Flags            : Unsigned_8  := 0;
      Local_Port       : Unsigned_16 := 0;
      Remote_Port      : Unsigned_16 := 0;
      Remote_IP        : Unsigned_32 := 0;
      Tenant_ID        : Unsigned_32 := 0;
      SND_UNA          : Unsigned_32 := 0;
      SND_NXT          : Unsigned_32 := 0;
      RCV_NXT          : Unsigned_32 := 0;
      RX_Pool_Slot     : Unsigned_16 := 0;
      TX_Pool_Slot     : Unsigned_16 := 0;
      App_Buf_Slot     : Unsigned_16 := 0;
      Peer_Window      : Unsigned_16 := 0;
      Last_Activity_Ms : Unsigned_64 := 0;
      RTO_Deadline_Ms  : Unsigned_64 := 0;
      Next_Free        : Unsigned_32 := 0;
      Prev_Active      : Unsigned_32 := 0;
      Next_Active      : Unsigned_32 := 0;
      Reserved         : Unsigned_32 := 0;
   end record;

   procedure Init_TCB_Arena
     (Usable_RAM_Bytes : Unsigned_64;
      Arena_Base_Phys  : Unsigned_64;
      Capacity_Out     : out Natural;
      Bytes_Out        : out Unsigned_64;
      Success          : out Boolean);

   function Arena_Capacity return Natural;
   function Arena_Active_Count return Natural;
   function Arena_Free_Count return Natural;
   function Arena_Base return Unsigned_64;
   function Arena_Bytes return Unsigned_64;

   procedure Alloc_TCB (Slot : out TCB_Slot_ID; Ok : out Boolean);
   procedure Free_TCB (Slot : TCB_Slot_ID);

end NakedKV_TCB_Arena;
