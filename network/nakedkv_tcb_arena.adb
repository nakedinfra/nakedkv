with System.Storage_Elements; use System.Storage_Elements;
with NakedKV_HW_Ext;          use NakedKV_HW_Ext;

package body NakedKV_TCB_Arena is

   Slot_Stride_Bytes : constant Unsigned_64 := 128;

   type TCB_Array is array (1 .. Max_Arena_Capacity) of Compact_TCB;

   Arena_Ready  : Boolean     := False;
   Base_Phys    : Unsigned_64 := 0;
   Total_Bytes  : Unsigned_64 := 0;
   Cap          : Natural     := 0;
   Active_Cnt   : Natural     := 0;
   Free_Head    : TCB_Slot_ID := No_TCB_Slot;
   Active_Head  : TCB_Slot_ID := No_TCB_Slot;

   function Compute_Target_Capacity (Usable_RAM_Bytes : Unsigned_64) return Natural is
      GiB : constant Unsigned_64 := 1024 * 1024 * 1024;
      MiB : constant Unsigned_64 := 1024 * 1024;
   begin
      if Usable_RAM_Bytes >= 8 * GiB then
         return 1_048_576;
      elsif Usable_RAM_Bytes >= 2 * GiB then
         return 131_072;
      elsif Usable_RAM_Bytes >= 512 * MiB then
         return 16_384;
      else
         return 4_096;
      end if;
   end Compute_Target_Capacity;

   procedure Init_TCB_Arena
     (Usable_RAM_Bytes : Unsigned_64;
      Arena_Base_Phys  : Unsigned_64;
      Capacity_Out     : out Natural;
      Bytes_Out        : out Unsigned_64;
      Success          : out Boolean)
   is
      Target_Cap : constant Natural     := Compute_Target_Capacity (Usable_RAM_Bytes);
      Need_Bytes : constant Unsigned_64 := Unsigned_64 (Target_Cap) * Slot_Stride_Bytes;
      Map_OK     : Boolean              := False;
   begin
      Arena_Ready  := False;
      Base_Phys    := 0;
      Total_Bytes  := 0;
      Cap          := 0;
      Active_Cnt   := 0;
      Free_Head    := No_TCB_Slot;
      Active_Head  := No_TCB_Slot;
      Capacity_Out := 0;
      Bytes_Out    := 0;
      Success      := False;

      if Arena_Base_Phys = 0 or else Target_Cap = 0 then
         return;
      end if;

      Map_TCB_Arena (Arena_Base_Phys, Need_Bytes, Map_OK);
      if not Map_OK then
         return;
      end if;

      declare
         Slots : TCB_Array
           with Address => To_Address (Integer_Address (Arena_Base_Phys));
         pragma Import (Ada, Slots);
      begin
         for I in 1 .. Target_Cap loop
            Slots (I).In_Use           := False;
            Slots (I).State_Code       := 0;
            Slots (I).Owner_Core       := 0;
            Slots (I).Flags            := 0;
            Slots (I).Local_Port       := 0;
            Slots (I).Remote_Port      := 0;
            Slots (I).Remote_IP        := 0;
            Slots (I).Tenant_ID        := 0;
            Slots (I).SND_UNA          := 0;
            Slots (I).SND_NXT          := 0;
            Slots (I).RCV_NXT          := 0;
            Slots (I).RX_Pool_Slot     := 0;
            Slots (I).TX_Pool_Slot     := 0;
            Slots (I).App_Buf_Slot     := 0;
            Slots (I).Peer_Window      := 0;
            Slots (I).Last_Activity_Ms := 0;
            Slots (I).RTO_Deadline_Ms  := 0;
            Slots (I).Next_Free        := (if I < Target_Cap then Unsigned_32 (I + 1) else 0);
            Slots (I).Prev_Active      := 0;
            Slots (I).Next_Active      := 0;
            Slots (I).Reserved         := 0;
         end loop;
      end;

      Base_Phys    := Arena_Base_Phys;
      Total_Bytes  := Need_Bytes;
      Cap          := Target_Cap;
      Active_Cnt   := 0;
      Free_Head    := 1;
      Active_Head  := No_TCB_Slot;
      Arena_Ready  := True;
      Capacity_Out := Target_Cap;
      Bytes_Out    := Need_Bytes;
      Success      := True;
   end Init_TCB_Arena;

   function Arena_Capacity return Natural is (Cap);
   function Arena_Active_Count return Natural is (Active_Cnt);
   function Arena_Free_Count return Natural is (Cap - Active_Cnt);
   function Arena_Base return Unsigned_64 is (Base_Phys);
   function Arena_Bytes return Unsigned_64 is (Total_Bytes);

   procedure Alloc_TCB (Slot : out TCB_Slot_ID; Ok : out Boolean) is
   begin
      Slot := No_TCB_Slot;
      Ok   := False;
      if not Arena_Ready or else Free_Head = No_TCB_Slot then
         return;
      end if;

      declare
         Slots : TCB_Array
           with Address => To_Address (Integer_Address (Base_Phys));
         pragma Import (Ada, Slots);
         Idx : constant TCB_Slot_ID := Free_Head;
      begin
         Free_Head                := TCB_Slot_ID (Slots (Idx).Next_Free);
         Slots (Idx).In_Use       := True;
         Slots (Idx).Next_Free    := 0;
         Slots (Idx).Prev_Active  := 0;
         Slots (Idx).Next_Active  := Unsigned_32 (Active_Head);
         if Active_Head /= No_TCB_Slot then
            Slots (Active_Head).Prev_Active := Unsigned_32 (Idx);
         end if;
         Active_Head := Idx;
         Active_Cnt  := Active_Cnt + 1;
         Slot        := Idx;
         Ok          := True;
      end;
   end Alloc_TCB;

   procedure Free_TCB (Slot : TCB_Slot_ID) is
   begin
      if not Arena_Ready or else Slot = No_TCB_Slot or else Slot > Cap then
         return;
      end if;

      declare
         Slots : TCB_Array
           with Address => To_Address (Integer_Address (Base_Phys));
         pragma Import (Ada, Slots);
         Prev_A : constant TCB_Slot_ID := TCB_Slot_ID (Slots (Slot).Prev_Active);
         Next_A : constant TCB_Slot_ID := TCB_Slot_ID (Slots (Slot).Next_Active);
      begin
         if not Slots (Slot).In_Use then
            return;
         end if;

         --  Unlink from intrusive active doubly-linked list in O(1)
         if Prev_A /= No_TCB_Slot then
            Slots (Prev_A).Next_Active := Unsigned_32 (Next_A);
         else
            Active_Head := Next_A;
         end if;
         if Next_A /= No_TCB_Slot then
            Slots (Next_A).Prev_Active := Unsigned_32 (Prev_A);
         end if;

         --  Zeroize & push onto O(1) freelist
         Slots (Slot).In_Use           := False;
         Slots (Slot).State_Code       := 0;
         Slots (Slot).Flags            := 0;
         Slots (Slot).Local_Port       := 0;
         Slots (Slot).Remote_Port      := 0;
         Slots (Slot).Remote_IP        := 0;
         Slots (Slot).Tenant_ID        := 0;
         Slots (Slot).SND_UNA          := 0;
         Slots (Slot).SND_NXT          := 0;
         Slots (Slot).RCV_NXT          := 0;
         Slots (Slot).RX_Pool_Slot     := 0;
         Slots (Slot).TX_Pool_Slot     := 0;
         Slots (Slot).App_Buf_Slot     := 0;
         Slots (Slot).Peer_Window      := 0;
         Slots (Slot).Last_Activity_Ms := 0;
         Slots (Slot).RTO_Deadline_Ms  := 0;
         Slots (Slot).Prev_Active      := 0;
         Slots (Slot).Next_Active      := 0;
         Slots (Slot).Next_Free        := Unsigned_32 (Free_Head);
         Free_Head                     := Slot;
         if Active_Cnt > 0 then
            Active_Cnt := Active_Cnt - 1;
         end if;
      end;
   end Free_TCB;

end NakedKV_TCB_Arena;
