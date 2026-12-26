package body NakedKV_RSS is

   procedure Init_RSS
     (Ctx             : out RSS_Context;
      Detected_Queues : Positive;
      Online_Cores    : Positive;
      HW_MultiQueue   : Boolean;
      Key             : RSS_Key_Array := Default_RSS_Key)
   is
      Q_Lim : Natural := Detected_Queues;
   begin
      if Online_Cores < Q_Lim then
         Q_Lim := Online_Cores;
      end if;
      if Q_Lim > Max_RSS_Queues then
         Q_Lim := Max_RSS_Queues;
      end if;
      if Q_Lim = 0 then
         Q_Lim := 1;
      end if;

      Ctx.Initialized   := True;
      Ctx.HW_MultiQueue := HW_MultiQueue and then Q_Lim > 1;
      Ctx.Active_Queues := RSS_Queue_Count (Q_Lim);
      Ctx.Key           := Key;

      for Q in RSS_Queue_ID loop
         Ctx.Queues (Q).Active          := (Q < Q_Lim);
         Ctx.Queues (Q).Owner_Core      := Q mod Online_Cores;
         Ctx.Queues (Q).Packets_Steered := 0;
         Ctx.Queues (Q).Bytes_Steered   := 0;
         Ctx.Queues (Q).TCP_Packets     := 0;
         Ctx.Queues (Q).Non_TCP_Packets := 0;
      end loop;
   end Init_RSS;

   function Key_Word_BE (Key : RSS_Key_Array; Byte_Idx : Positive) return Unsigned_32 is
      function K (I : Natural) return Unsigned_32 is
      begin
         if I in Key'Range then
            return Unsigned_32 (Key (I));
         else
            return 0;
         end if;
      end K;
   begin
      return
        Shift_Left (K (Byte_Idx), 24)
        or Shift_Left (K (Byte_Idx + 1), 16)
        or Shift_Left (K (Byte_Idx + 2), 8)
        or K (Byte_Idx + 3);
   end Key_Word_BE;

   function Toeplitz_Hash
     (Key   : RSS_Key_Array;
      Input : Byte_Array) return Unsigned_32
   is
      Result  : Unsigned_32 := 0;
      Key_Off : Natural     := 0;
   begin
      for I in Input'Range loop
         declare
            B : constant Byte := Input (I);
         begin
            for Bit in reverse 0 .. 7 loop
               if (Shift_Right (B, Bit) and 1) /= 0 then
                  declare
                     Byte_Pos : constant Positive := Key'First + (Key_Off / 8);
                     Shift_N  : constant Natural  := Key_Off mod 8;
                     W_Hi     : constant Unsigned_32 := Key_Word_BE (Key, Byte_Pos);
                     W_Lo     : constant Unsigned_32 :=
                       (if Byte_Pos + 4 in Key'Range
                        then Unsigned_32 (Key (Byte_Pos + 4))
                        else 0);
                     Window   : Unsigned_32;
                  begin
                     if Shift_N = 0 then
                        Window := W_Hi;
                     else
                        Window := Shift_Left (W_Hi, Shift_N)
                                  or Shift_Right (W_Lo, 8 - Shift_N);
                     end if;
                     Result := Result xor Window;
                  end;
               end if;
               Key_Off := Key_Off + 1;
            end loop;
         end;
      end loop;
      return Result;
   end Toeplitz_Hash;

   function Compute_Frame_RSS_Hash
     (Ctx       : RSS_Context;
      Frame     : Byte_Array;
      Frame_Len : Natural;
      Is_TCP    : out Boolean) return Unsigned_32
   is
      F : constant Natural := Frame'First;
   begin
      Is_TCP := False;
      --  Require Ethernet (14B) + minimum IPv4 (20B)
      if Frame_Len < 34 or else Frame_Len > Frame'Length then
         return 0;
      end if;

      --  EtherType must be IPv4 (0x0800)
      if Frame (F + 12) /= 16#08# or else Frame (F + 13) /= 16#00# then
         return 0;
      end if;

      declare
         IHL   : constant Natural := Natural (Frame (F + 14) and 16#0F#) * 4;
         Proto : constant Byte    := Frame (F + 23);
      begin
         if IHL < 20 or else 14 + IHL > Frame_Len then
            return 0;
         end if;

         --  TCP (6) or UDP (17): 4-tuple Toeplitz hash (12 bytes)
         if (Proto = 6 or else Proto = 17) and then 14 + IHL + 4 <= Frame_Len then
            declare
               Tuple_12 : Byte_Array (1 .. 12);
               L4_Off   : constant Natural := F + 14 + IHL;
            begin
               Is_TCP := (Proto = 6);
               --  Src IP (4B) + Dst IP (4B) + Src Port (2B) + Dst Port (2B)
               Tuple_12 (1 .. 4)   := Frame (F + 26 .. F + 29);
               Tuple_12 (5 .. 8)   := Frame (F + 30 .. F + 33);
               Tuple_12 (9 .. 12)  := Frame (L4_Off .. L4_Off + 3);
               return Toeplitz_Hash (Ctx.Key, Tuple_12);
            end;
         else
            --  Non-TCP/UDP IPv4: 2-tuple IP Toeplitz hash (8 bytes)
            declare
               Tuple_8 : constant Byte_Array (1 .. 8) := Frame (F + 26 .. F + 33);
            begin
               return Toeplitz_Hash (Ctx.Key, Tuple_8);
            end;
         end if;
      end;
   end Compute_Frame_RSS_Hash;

   procedure Steer_Frame
     (Ctx       : in out RSS_Context;
      Frame     : Byte_Array;
      Frame_Len : Natural;
      Queue_Out : out RSS_Queue_ID)
   is
      Is_TCP : Boolean     := False;
      Hash   : Unsigned_32 := 0;
   begin
      if not Ctx.Initialized or else Ctx.Active_Queues = 1 then
         Queue_Out := 0;
         if Ctx.Initialized then
            Ctx.Queues (0).Packets_Steered := Ctx.Queues (0).Packets_Steered + 1;
            Ctx.Queues (0).Bytes_Steered   :=
              Ctx.Queues (0).Bytes_Steered + Unsigned_64 (Frame_Len);
         end if;
         return;
      end if;

      Hash      := Compute_Frame_RSS_Hash (Ctx, Frame, Frame_Len, Is_TCP);
      Queue_Out := RSS_Queue_ID (Natural (Hash mod Unsigned_32 (Ctx.Active_Queues)));

      Ctx.Queues (Queue_Out).Packets_Steered :=
        Ctx.Queues (Queue_Out).Packets_Steered + 1;
      Ctx.Queues (Queue_Out).Bytes_Steered :=
        Ctx.Queues (Queue_Out).Bytes_Steered + Unsigned_64 (Frame_Len);
      if Is_TCP then
         Ctx.Queues (Queue_Out).TCP_Packets :=
           Ctx.Queues (Queue_Out).TCP_Packets + 1;
      else
         Ctx.Queues (Queue_Out).Non_TCP_Packets :=
           Ctx.Queues (Queue_Out).Non_TCP_Packets + 1;
      end if;
   end Steer_Frame;

end NakedKV_RSS;
