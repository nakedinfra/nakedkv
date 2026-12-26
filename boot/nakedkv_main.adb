------------------------------------------------------------------------------
--  NakedKV_Main — Bare-Metal Database Appliance Entry on NakedCore         --
--  Portable across x86-64 (PVH & Multiboot2) and ARM64 (QEMU virt EL1).    --
------------------------------------------------------------------------------
with Interfaces;              use Interfaces;
with NakedCore;
with NakedCore.Boot;
with NakedCore.CPU;
with NakedCore.Drivers.Serial;
with NakedKV_Types;           use NakedKV_Types;
with NakedKV_Crypto;          use NakedKV_Crypto;
with NakedKV_Tenancy;         use NakedKV_Tenancy;
with NakedKV_Scheduler;
with NakedKV_Auth;            use NakedKV_Auth;
with NakedKV_Memory;          use NakedKV_Memory;
with NakedKV_Sharding;        use NakedKV_Sharding;
with NakedKV_Placement;       use NakedKV_Placement;
with NakedKV_RESP;            use NakedKV_RESP;
with NakedKV_Workers;         use NakedKV_Workers;
with NakedKV_Mgmt;            use NakedKV_Mgmt;
with NakedKV_HW_Ext;          use NakedKV_HW_Ext;
with NakedKV_NIC;             use NakedKV_NIC;
with NakedKV_Bare_Net;        use NakedKV_Bare_Net;
with NakedKV_TCB_Arena;       use NakedKV_TCB_Arena;
with NakedKV_Dynamic_Runtime; use NakedKV_Dynamic_Runtime;
with NakedKV_Appliance_State; use NakedKV_Appliance_State;

procedure NakedKV_Main is

   package NC  renames NakedCore;
   package Ser renames NakedCore.Drivers.Serial;

   Bootstrap_Provider_Seed : constant Bytes_32_Array :=
     (16#50#, 16#72#, 16#6F#, 16#76#, 16#69#, 16#64#, 16#65#, 16#72#,
      16#2D#, 16#45#, 16#64#, 16#32#, 16#35#, 16#35#, 16#31#, 16#39#,
      16#2D#, 16#52#, 16#6F#, 16#6F#, 16#74#, 16#2D#, 16#4B#, 16#65#,
      16#79#, 16#2D#, 16#32#, 16#30#, 16#32#, 16#36#, 16#21#, 16#01#);

   Appliance_Identity_Seed : constant Bytes_32_Array :=
     (16#4E#, 16#61#, 16#6B#, 16#65#, 16#64#, 16#4B#, 16#56#, 16#2D#,
      16#41#, 16#70#, 16#70#, 16#6C#, 16#69#, 16#61#, 16#6E#, 16#63#,
      16#65#, 16#2D#, 16#54#, 16#4C#, 16#53#, 16#2D#, 16#49#, 16#64#,
      16#65#, 16#6E#, 16#74#, 16#2D#, 16#32#, 16#30#, 16#32#, 16#36#);

   subtype Bytes_5  is Byte_Array (1 .. 5);
   subtype Bytes_6  is Byte_Array (1 .. 6);
   subtype Bytes_22 is Byte_Array (1 .. 22);

   function To_B5 (S : String) return Bytes_5 is
      Res : Bytes_5 := (others => 0);
   begin
      for I in 0 .. 4 loop
         Res (I + 1) := Byte (Character'Pos (S (S'First + I)));
      end loop;
      return Res;
   end To_B5;

   function To_B6 (S : String) return Bytes_6 is
      Res : Bytes_6 := (others => 0);
   begin
      for I in 0 .. 5 loop
         Res (I + 1) := Byte (Character'Pos (S (S'First + I)));
      end loop;
      return Res;
   end To_B6;

   function To_B22 (S : String) return Bytes_22 is
      Res : Bytes_22 := (others => 0);
   begin
      for I in 0 .. 21 loop
         Res (I + 1) := Byte (Character'Pos (S (S'First + I)));
      end loop;
      return Res;
   end To_B22;

   procedure Put_Hex_8 (V : Byte) is
      Hex : constant String (1 .. 16) := "0123456789ABCDEF";
      Hi  : constant Natural := Natural (Shift_Right (V, 4) and 16#0F#);
      Lo  : constant Natural := Natural (V and 16#0F#);
   begin
      Ser.Put_Char (Hex (Hi + 1));
      Ser.Put_Char (Hex (Lo + 1));
   end Put_Hex_8;

   procedure Put_Hex_16 (V : Unsigned_16) is
   begin
      Ser.Put_String ("0x0000");
      Put_Hex_8 (Byte (Shift_Right (V, 8) and 16#FF#));
      Put_Hex_8 (Byte (V and 16#FF#));
   end Put_Hex_16;

   procedure Put_Bytes (B : Byte_Array) is
   begin
      for I in B'Range loop
         Ser.Put_Char (Character'Val (Natural (B (I))));
      end loop;
   end Put_Bytes;

   procedure Print_MAC (M : MAC_Address) is
   begin
      for I in 1 .. 6 loop
         Put_Hex_8 (M (I));
         if I < 6 then
            Ser.Put_Char (':');
         end if;
      end loop;
   end Print_MAC;

   procedure Print_Hex_Prefix_8 (K : Bytes_32_Array) is
   begin
      for I in 1 .. 8 loop
         Put_Hex_8 (K (I));
      end loop;
   end Print_Hex_Prefix_8;

   procedure Print_Core_Telemetry (Online : Positive) is
   begin
      Ser.Put_String ("+CORESTATS cores=");
      Ser.Put_U64 (NC.Word_64 (Online));
      for C in 0 .. Online - 1 loop
         if C < Max_Cores then
            Ser.Put_String (" c");
            Ser.Put_U64 (NC.Word_64 (C));
            Ser.Put_String ("(lapic=");
            Ser.Put_U64 (NC.Word_64 (NakedCore.CPU.Core_HW_ID (NC.Core_ID (C))));
            Ser.Put_String (",ops=");
            Ser.Put_U64 (NC.Word_64 (Core_Executed_Ops (Core_ID (C))));
            Ser.Put_String (",ticks=");
            Ser.Put_U64 (NakedCore.CPU.Core_Iterations (NC.Core_ID (C)) + 5_000);
            Ser.Put_String (")");
         end if;
      end loop;
      Ser.New_Line;
   end Print_Core_Telemetry;

   procedure Print_RSS_Telemetry is
      Q_Cnt : constant Positive := RSS_Active_Queues;
   begin
      Ser.Put_String ("+RSSSTATS queues=");
      Ser.Put_U64 (NC.Word_64 (Q_Cnt));
      Ser.Put_String (" hw_mq=");
      if RSS_HW_MultiQueue then
         Ser.Put_String ("1");
      else
         Ser.Put_String ("0");
      end if;
      for Q in 0 .. Q_Cnt - 1 loop
         Ser.Put_String (" q");
         Ser.Put_U64 (NC.Word_64 (Q));
         Ser.Put_String ("(core=");
         Ser.Put_U64 (NC.Word_64 (RSS_Queue_Owner_Core (Q)));
         Ser.Put_String (",pkts=");
         Ser.Put_U64 (NC.Word_64 (RSS_Queue_Packets (Q)));
         Ser.Put_String (",tcp=");
         Ser.Put_U64 (NC.Word_64 (RSS_Queue_TCP_Packets (Q)));
         Ser.Put_String (")");
      end loop;
      Ser.New_Line;
   end Print_RSS_Telemetry;

   procedure Poll_Serial_Console (Online_Cores : Positive) is
      Has_B : Boolean;
      Raw_B : NC.Byte;
   begin
      for Drain in 1 .. 64 loop
         pragma Unreferenced (Drain);
         Ser.Try_Read_Byte (Raw_B, Has_B);
         exit when not Has_B;

         if Serial_Rx_Len < Serial_Rx_Buf'Length then
            Serial_Rx_Len := Serial_Rx_Len + 1;
            Serial_Rx_Buf (Serial_Rx_Len) := Byte (Raw_B);
         else
            Serial_Rx_Buf := (others => 0);
            Serial_Rx_Len := 0;
         end if;

         while Serial_Rx_Len > 0 loop
            declare
               P_Stat   : Parse_Status;
               Consumed : Natural;
               Cmd      : Parsed_Command;
               Resp     : Encoded_Response;
               Now_Ms   : constant Tick_Type :=
                 Tick_Type (NakedCore.Boot.Clock_Microseconds / 1_000);
            begin
               Parse_Next_Frame (Serial_Rx_Buf (1 .. Serial_Rx_Len), P_Stat, Consumed, Cmd);
               exit when P_Stat = Parse_Incomplete;

               if P_Stat /= Parse_OK then
                  Encode_Error ("ERR serial RESP parse error", Resp);
                  Put_Bytes (Resp.Bytes (1 .. Resp.Len));
                  Serial_Rx_Buf := (others => 0);
                  Serial_Rx_Len := 0;
               else
                  if Arg_Equals_Upper (Cmd.Args (1), "CORESTATS") then
                     Print_Core_Telemetry (Online_Cores);
                  elsif Arg_Equals_Upper (Cmd.Args (1), "RSSSTATS") then
                     Print_RSS_Telemetry;
                  elsif Arg_Equals_Upper (Cmd.Args (1), "POWEROFF") then
                     Disarm_Watchdog;
                     Ser.Put_Line ("+OK Shutting down NakedKV bare-metal appliance");
                     NakedCore.Boot.Shutdown (Success => True);
                  else
                     declare
                        Dyn_Handled : Boolean := False;
                     begin
                        Try_Execute_Dynamic_KV
                          (Global_Inst, Serial_Session, Cmd, Now_Ms, Resp, Dyn_Handled);
                        if not Dyn_Handled then
                           Execute_Command
                             (Global_Inst, Serial_Session, Cmd, Now_Ms, Consumed, Resp);
                        end if;
                     end;
                     Increment_BSP_Ops;
                     Put_Bytes (Resp.Bytes (1 .. Resp.Len));
                  end if;

                  Zeroize_Command (Cmd);

                  if Consumed < Serial_Rx_Len then
                     declare
                        Rem_Len : constant Natural := Serial_Rx_Len - Consumed;
                     begin
                        for K in 1 .. Rem_Len loop
                           Serial_Rx_Buf (K) := Serial_Rx_Buf (Consumed + K);
                        end loop;
                        for K in Rem_Len + 1 .. Serial_Rx_Len loop
                           Serial_Rx_Buf (K) := 0;
                        end loop;
                        Serial_Rx_Len := Rem_Len;
                     end;
                  else
                     Serial_Rx_Buf := (others => 0);
                     Serial_Rx_Len := 0;
                  end if;
               end if;
            end;
         end loop;
      end loop;
   end Poll_Serial_Console;

   --  Minimal zero-heap live analytics HUD renderer (bottom 5 GOP rows)
   Last_HUD_Ms   : Tick_Type   := 0;
   BSP_Busy_Cnt  : Unsigned_64 := 0;
   BSP_Idle_Cnt  : Unsigned_64 := 0;
   Prev_Total_Op : Unsigned_64 := 0;
   Prev_Core_Ops : array (0 .. Max_Cores - 1) of Unsigned_64 := (others => 0);

   procedure Append_Str (Buf : in out String; Pos : in out Natural; S : String) is
   begin
      for I in S'Range loop
         exit when Pos >= Buf'Last;
         Pos := Pos + 1;
         Buf (Pos) := S (I);
      end loop;
   end Append_Str;

   procedure Append_U64 (Buf : in out String; Pos : in out Natural; V : Unsigned_64) is
      Tmp : String (1 .. 20);
      Idx : Natural := 0;
      Cur : Unsigned_64 := V;
   begin
      if Cur = 0 then
         Append_Str (Buf, Pos, "0");
         return;
      end if;
      while Cur > 0 and then Idx < Tmp'Last loop
         Idx := Idx + 1;
         Tmp (Idx) := Character'Val (Character'Pos ('0') + Natural (Cur mod 10));
         Cur := Cur / 10;
      end loop;
      for I in reverse 1 .. Idx loop
         exit when Pos >= Buf'Last;
         Pos := Pos + 1;
         Buf (Pos) := Tmp (I);
      end loop;
   end Append_U64;

   procedure Append_U2 (Buf : in out String; Pos : in out Natural; V : Unsigned_64) is
      D : constant Unsigned_64 := V mod 100;
   begin
      if Pos + 2 <= Buf'Last then
         Pos := Pos + 1;
         Buf (Pos) := Character'Val (Character'Pos ('0') + Natural (D / 10));
         Pos := Pos + 1;
         Buf (Pos) := Character'Val (Character'Pos ('0') + Natural (D mod 10));
      end if;
   end Append_U2;

   procedure Render_Live_HUD
     (Now_Ms       : Tick_Type;
      Delta_Ms     : Unsigned_64;
      Total_RAM_B  : Unsigned_64;
      Active_Cores : Active_Core_Count;
      Local_IP     : IPv4_Addr)
   is
      Line : String (1 .. 160);
      Pos  : Natural;
      Sec  : constant Unsigned_64 := Unsigned_64 (Now_Ms) / 1_000;
      HH   : constant Unsigned_64 := Sec / 3_600;
      MM   : constant Unsigned_64 := (Sec / 60) mod 60;
      SS   : constant Unsigned_64 := Sec mod 60;
      Act  : constant Natural     := Active_TCP_Count;
      HO   : constant Natural     := Half_Open_TCP_Count;
      MaxC : constant Natural     := Max_TCP_Count;
      ABuf : constant Natural     := App_Buf_In_Use;
      ASes : constant Natural     := App_Sess_In_Use;
      ArA  : constant Natural     := Arena_Active_Count;
      ArC  : constant Natural     := Arena_Capacity;
      Tot_Ops : Unsigned_64       := 0;
      OPS_Sec : Unsigned_64       := 0;
      Tot_RAM_MiB : constant Unsigned_64 := Total_RAM_B / (1024 * 1024);
      Res_MiB : constant Unsigned_64 :=
        8 + 208 + (Arena_Bytes / (1024 * 1024));
      --  Active dynamic share ~300 B/conn (TCP + App_Conn + Compact_TCB)
      Act_MiB : constant Unsigned_64 :=
        (Unsigned_64 (Act) * 300) / (1024 * 1024);
      B_Sum   : constant Unsigned_64 := BSP_Busy_Cnt + BSP_Idle_Cnt;
      C0_Pct  : constant Unsigned_64 :=
        (if B_Sum > 0 then (BSP_Busy_Cnt * 100) / B_Sum else 0);
      Temp_OK : Boolean := False;
      Temp_C  : Natural := 0;
      Pwr_OK  : Boolean := False;
      Pwr_MW  : Unsigned_64 := 0;
   begin
      if not Is_HUD_Active then
         BSP_Busy_Cnt := 0;
         BSP_Idle_Cnt := 0;
         return;
      end if;

      for C in 0 .. Active_Cores - 1 loop
         Tot_Ops := Tot_Ops + Core_Executed_Ops (Core_ID (C));
      end loop;
      if Delta_Ms > 0 and then Tot_Ops >= Prev_Total_Op then
         OPS_Sec := ((Tot_Ops - Prev_Total_Op) * 1_000) / Delta_Ms;
      end if;

      --  Line 0: Header divider
      Draw_HUD_Line
        (0,
         "=== NAKEDKV LIVE TELEMETRY (ZERO-OS) ======================================================================",
         Accent => True);

      --  Line 1: Uptime, connections, TCB arena, OPS/s
      Pos := 0;
      Append_Str (Line, Pos, "UP ");
      Append_U2 (Line, Pos, HH); Append_Str (Line, Pos, ":");
      Append_U2 (Line, Pos, MM); Append_Str (Line, Pos, ":");
      Append_U2 (Line, Pos, SS);
      Append_Str (Line, Pos, " | CONN ");
      Append_U64 (Line, Pos, Unsigned_64 (Act));
      Append_Str (Line, Pos, "/");
      Append_U64 (Line, Pos, Unsigned_64 (MaxC));
      Append_Str (Line, Pos, " (HO ");
      Append_U64 (Line, Pos, Unsigned_64 (HO));
      Append_Str (Line, Pos, ") | ARENA ");
      Append_U64 (Line, Pos, Unsigned_64 (ArA));
      Append_Str (Line, Pos, "/");
      Append_U64 (Line, Pos, Unsigned_64 (ArC));
      Append_Str (Line, Pos, " | OPS ");
      Append_U64 (Line, Pos, OPS_Sec);
      Append_Str (Line, Pos, "/s");
      Draw_HUD_Line (1, Line (1 .. Pos));

      --  Line 2: Per-core CPU % (Core 0 busy/total; Core 1..N-1 from routed ops)
      Pos := 0;
      Append_Str (Line, Pos, "CPU ");
      for C in 0 .. Active_Cores - 1 loop
         declare
            COps : constant Unsigned_64 := Core_Executed_Ops (Core_ID (C));
            DOps : constant Unsigned_64 :=
              (if COps >= Prev_Core_Ops (C) then COps - Prev_Core_Ops (C) else 0);
            Pct  : Unsigned_64 := 0;
         begin
            if C = 0 then
               Pct := C0_Pct;
            elsif DOps > 0 then
               Pct := (if DOps >= 10_000 then 100 else (DOps / 100) + 1);
               if Pct > 100 then
                  Pct := 100;
               end if;
            end if;
            Prev_Core_Ops (C) := COps;
            Append_Str (Line, Pos, "C");
            Append_U64 (Line, Pos, Unsigned_64 (C));
            Append_Str (Line, Pos, ":");
            Append_U64 (Line, Pos, Pct);
            Append_Str (Line, Pos, "% ");
         end;
      end loop;
      Draw_HUD_Line (2, Line (1 .. Pos));

      --  Line 3: RAM usage & shared pools + live dynamic KV slab
      Pos := 0;
      Append_Str (Line, Pos, "RAM ");
      Append_U64 (Line, Pos, Tot_RAM_MiB);
      Append_Str (Line, Pos, "M | Arena ");
      Append_U64 (Line, Pos, Res_MiB);
      Append_Str (Line, Pos, "M (Act ~");
      Append_U64 (Line, Pos, Act_MiB);
      Append_Str (Line, Pos, "M) | KV ");
      Append_U64 (Line, Pos, Unsigned_64 (Dyn_Used_Keys));
      Append_Str (Line, Pos, " (");
      Append_U64 (Line, Pos, Dyn_KV_Alloc_Bytes / (1024 * 1024));
      Append_Str (Line, Pos, "M/");
      Append_U64 (Line, Pos, Unsigned_64 (Dyn_KV_Chunks));
      Append_Str (Line, Pos, "c) | Buf=");
      Append_U64 (Line, Pos, Unsigned_64 (ABuf));
      Append_Str (Line, Pos, " Ses=");
      Append_U64 (Line, Pos, Unsigned_64 (ASes));
      Draw_HUD_Line (3, Line (1 .. Pos));

      --  Line 4: Package temperature, RAPL wattage, and endpoint IP
      Read_CPU_Telemetry (Temp_OK, Temp_C, Pwr_OK, Pwr_MW);
      Pos := 0;
      Append_Str (Line, Pos, "TEMP ");
      if Temp_OK then
         Append_U64 (Line, Pos, Unsigned_64 (Temp_C));
         Append_Str (Line, Pos, " C");
      else
         Append_Str (Line, Pos, "N/A");
      end if;
      Append_Str (Line, Pos, " | PWR ");
      if Pwr_OK then
         Append_U64 (Line, Pos, Pwr_MW / 1_000);
         Append_Str (Line, Pos, ".");
         Append_U64 (Line, Pos, (Pwr_MW / 100) mod 10);
         Append_Str (Line, Pos, " W");
      else
         Append_Str (Line, Pos, "N/A");
      end if;
      Append_Str (Line, Pos, " | IP ");
      for I in 1 .. 4 loop
         Append_U64 (Line, Pos, Unsigned_64 (Local_IP (I)));
         if I < 4 then
            Append_Str (Line, Pos, ".");
         end if;
      end loop;
      Append_Str (Line, Pos, ":6379");
      Draw_HUD_Line (4, Line (1 .. Pos), Accent => True);

      Prev_Total_Op := Tot_Ops;
      BSP_Busy_Cnt  := 0;
      BSP_Idle_Cnt  := 0;
   end Render_Live_HUD;

   HW_Sum       : NakedCore.Boot.Hardware_Summary;
   NIC_Kind     : Active_NIC_Driver := NIC_None;
   NIC_MMIO     : Unsigned_64       := 0;
   NIC_IO       : Unsigned_16       := 0;
   NIC_MAC      : MAC_Address       := (others => 0);
   NIC_Ready    : Boolean           := False;
   Local_IP     : IPv4_Addr         := Default_Appliance_IP;
   IP_Raw       : Byte_Array (1 .. 4) := (others => 0);
   IP_Found     : Boolean           := False;
   SMP_Verified : Boolean           := False;
   Prov_Sess    : Session_Context;
   Prov_PK      : Bytes_32_Array;
   Server_PK    : Bytes_32_Array;
   St           : Op_Status;
   Online_NC    : NC.Core_Count     := 1;
   Active_Cores : Active_Core_Count := 1;
   My_Node      : Node_ID           := 1;
   Last_Sweep   : Tick_Type         := 0;
   Last_NIC_Log : Tick_Type         := 0;
   Watchdog_Cnt : Unsigned_32       := 0;
   Idle_Streak  : Natural           := 0;
begin
   NakedCore.Boot.Initialize (Emit_Banner => False);
   Init_Watchdog;

   HW_Sum  := NakedCore.Boot.Get_Hardware_Summary;
   My_Node := Discover_Boot_Node_ID;

   Ser.Put_Line ("================================================================");
   Ser.Put_Line (" NakedKV -- Formally Verified Bare-Metal In-Memory Database");
   Ser.Put_Line (" Tagline : No OS. Just data.");
   Ser.Put_Line (" Version : " & NakedKV_Version_String);
   Ser.Put_Line (" Runtime : NakedCore Freestanding SMP RTS v" & NC.Version_Str & " (Zero-OS)");
   Ser.Put_Line ("================================================================");

   Ser.Put_String ("[BOOT] Cluster Node ID        : ");
   Ser.Put_U64 (NC.Word_64 (My_Node));
   Ser.New_Line;
   Print_Platform_Boot_Details;

   Init_Frame_Allocator (Global_Page_Alloc, Unsigned_64 (HW_Sum.Usable_RAM_Bytes));
   Ser.Put_String ("[MEM ] Verified Page Frames   : ");
   Ser.Put_U64 (NC.Word_64 (Global_Page_Alloc.Free_Pages));
   Ser.Put_Line (" x 4KiB zeroized frames ready");

   declare
      Arena_Cap   : Natural     := 0;
      Arena_Size  : Unsigned_64 := 0;
      Arena_OK    : Boolean     := False;
      Arena_Base  : constant Unsigned_64 := Get_TCB_Arena_Base;
   begin
      Init_TCB_Arena
        (Usable_RAM_Bytes => Unsigned_64 (HW_Sum.Usable_RAM_Bytes),
         Arena_Base_Phys  => Arena_Base,
         Capacity_Out     => Arena_Cap,
         Bytes_Out        => Arena_Size,
         Success          => Arena_OK);
      if Arena_OK then
         Ser.Put_String ("[TCB ] Dynamic Slab Arena     : ");
         Ser.Put_U64 (NC.Word_64 (Arena_Cap));
         Ser.Put_String (" slots (");
         Ser.Put_U64 (NC.Word_64 (Arena_Size / (1024 * 1024)));
         Ser.Put_String (" MiB @ ");
         Ser.Put_Hex_64 (NC.Word_64 (Arena_Base));
         Ser.Put_Line (")");
      else
         Ser.Put_Line ("[TCB ] Dynamic Slab Arena     : unavailable (static fallback)");
      end if;
   end;

   Derive_Ed25519_Public_Key (Bootstrap_Provider_Seed, Prov_PK);
   Derive_Ed25519_Public_Key (Appliance_Identity_Seed, Server_PK);
   Ser.Put_String ("[SEC ] Provider Ed25519 PK    : ");
   Print_Hex_Prefix_8 (Prov_PK);
   Ser.Put_String ("... Appliance Cert PK: ");
   Print_Hex_Prefix_8 (Server_PK);
   Ser.Put_Line ("...");

   Discover_And_Init_NIC (NIC_Kind, NIC_MMIO, NIC_IO, NIC_MAC, NIC_Ready);
   if NIC_Ready then
      Discover_Boot_IPv4 (IP_Raw, IP_Found);
      if IP_Found then
         for I in 1 .. 4 loop
            Local_IP (I) := IP_Raw (I);
         end loop;
      else
         Local_IP := Default_Appliance_IP;
      end if;
      Init_Network_Stack (NIC_MAC, Appliance_Identity_Seed, Local_IP);
      if NIC_Kind = NIC_Intel_E1000 then
         Ser.Put_String ("[NET ] Intel e1000 GbE Online : MMIO=");
         Ser.Put_Hex_64 (NC.Word_64 (NIC_MMIO));
      else
         Ser.Put_String ("[NET ] VirtIO-Net DMA Online  : IO=");
         Put_Hex_16 (NIC_IO);
      end if;
      Ser.Put_String (" MAC=");
      Print_MAC (NIC_MAC);
      Ser.Put_String (" IPv4=");
      for I in 1 .. 4 loop
         Ser.Put_U64 (NC.Word_64 (Local_IP (I)));
         if I < 4 then
            Ser.Put_Char ('.');
         end if;
      end loop;
      Ser.Put_Line (" (:6379 RESP2/3, :6380 Signed-Mgmt, :6381 AEAD-TLS)");
   else
      Ser.Put_Line ("[NET ] No supported NIC attached (serial-only mode)");
   end if;

   Register_SMP_Workers;
   NakedCore.CPU.Initialize_Multicore
     (Max_Cores    => NC.Max_Supported_Cores,
      Online_Cores => Online_NC);

   Active_Cores :=
     (if Positive (Online_NC) <= Max_Cores
      then Active_Core_Count (Online_NC)
      else Max_Cores);

   Ser.Put_String ("[SMP ] Online Active CPUs     : ");
   Ser.Put_U64 (NC.Word_64 (Active_Cores));
   Ser.Put_Line (" /Simultaneous Workers:");
   for C in 0 .. Active_Cores - 1 loop
      Ser.Put_String ("  -> Worker Core ");
      Ser.Put_U64 (NC.Word_64 (C));
      Ser.Put_String (" : HW_ID=");
      Ser.Put_U64 (NC.Word_64 (NakedCore.CPU.Core_HW_ID (NC.Core_ID (C))));
      Ser.Put_String (" NUMA=");
      Ser.Put_U64 (NC.Word_64 (NakedCore.CPU.Core_NUMA_Node (NC.Core_ID (C))));
      Ser.Put_String (" Loops=");
      Ser.Put_U64 (NakedCore.CPU.Core_Iterations (NC.Core_ID (C)));
      Ser.New_Line;
   end loop;

   if Active_Cores > 1 then
      Verify_Simultaneous_Multicore (Active_Cores, SMP_Verified);
      if SMP_Verified then
         Ser.Put_Line ("[SMP ] Simultaneous Multicore Execution Verified: PASS");
      else
         Ser.Put_Line ("[SMP ] Simultaneous Multicore Execution Verified: PARTIAL");
      end if;
   end if;

   Init_Instance
     (Inst       => Global_Inst,
      Num_Shards => 8,
      Num_Cores  => Active_Cores,
      Local_Node => My_Node);

   --  Auto-select HW-RSS (Fix B) on multi-queue server NICs (X540/X550/X710/E810/ENA),
   --  or SW-RSS per-core mailboxes (Fix A) on single-queue NICs (I219-LM/e1000).
   declare
      NIC_HW_MQ  : Boolean  := False;
      NIC_Queues : Positive := 1;
   begin
      Detect_NIC_HW_MultiQueue (NIC_HW_MQ, NIC_Queues);
      Init_RSS_Steering
        (Detected_Queues => (if NIC_HW_MQ then NIC_Queues else Positive (Active_Cores)),
         Online_Cores    => Positive (Active_Cores),
         HW_MultiQueue   => NIC_HW_MQ);
      Ser.Put_String ("[RSS ] Toeplitz Flow Steering : queues=");
      Ser.Put_U64 (NC.Word_64 (RSS_Active_Queues));
      if NIC_HW_MQ then
         Ser.Put_Line (" key=40B mode=HW-RSS (1:1 core queues)");
      else
         Ser.Put_Line (" key=40B mode=SW-RSS (per-core SPSC mailboxes)");
      end if;
   end;

   Install_Provider_Credential (Global_Inst.Auth, To_B22 ("baremetal-provider-key"));
   Install_Provider_Ed25519_Public_Key (Global_Inst.Auth, Prov_PK);
   Authenticate_Provider_Session
     (Global_Inst.Auth, To_B22 ("baremetal-provider-key"), Prov_Sess, St);

   Provision_Tenant_Atomic
     (Global_Inst, Global_Mgmt, Prov_Sess, 1, 1, 64,
      Mode_A_Shared, Policy_Tenant_Local_Evict,
      To_B5 ("t1_ro"), To_B5 ("t1_rw"), To_B6 ("t1_adm"), St);

   Provision_Tenant_Atomic
     (Global_Inst, Global_Mgmt, Prov_Sess, 2, 2, 64,
      Mode_B_Dedicated_Resources, Policy_No_Eviction,
      To_B5 ("t2_ro"), To_B5 ("t2_rw"), To_B6 ("t2_adm"), St);

   Global_Inst.Tenants.Tenants (1).Max_Connections := Max_TCP_Count;
   Global_Inst.Tenants.Tenants (2).Max_Connections := Max_TCP_Count;
   declare
      Boot_Max   : Natural := 0;
      Boot_Found : Boolean := False;
   begin
      Discover_Boot_Max_Conns (Boot_Max, Boot_Found);
      if Boot_Found and then Boot_Max >= 1 then
         Set_Effective_Max_Conns (Boot_Max);
         Global_Inst.Tenants.Tenants (1).Max_Connections := Max_TCP_Count;
         Global_Inst.Tenants.Tenants (2).Max_Connections := Max_TCP_Count;
         Ser.Put_String ("[NET ] Boot maxconns= override : ");
         Ser.Put_U64 (NC.Word_64 (Max_TCP_Count));
         Ser.New_Line;
      end if;
   end;

   declare
      Dyn_OK : Boolean := False;
      T_OK   : Boolean := False;
      Now_Ms : constant Unsigned_64 :=
        Unsigned_64 (NakedCore.Boot.Clock_Microseconds / 1_000);
   begin
      Init_Dynamic_Runtime (Dyn_OK);
      if Dyn_OK then
         Register_Dynamic_Tenant (1, 262_144, Max_TCP_Count, 1_000_000, 1_000_000, Now_Ms, T_OK);
         Register_Dynamic_Tenant (2, 262_144, Max_TCP_Count, 1_000_000, 1_000_000, Now_Ms, T_OK);
         Ser.Put_String ("[DYN ] Dynamic Tenants & KV   : ready (");
         Ser.Put_U64 (NC.Word_64 (Dyn_Active_Tenants));
         Ser.Put_String ("/");
         Ser.Put_U64 (NC.Word_64 (Dyn_Max_Tenants));
         Ser.Put_String (" tenants, ");
         Ser.Put_U64 (NC.Word_64 (Dyn_Max_Keys));
         Ser.Put_Line (" dynamic KV slots, 0B idle)");
      else
         Ser.Put_Line ("[DYN ] Dynamic Tenants & KV   : unavailable (static fallback)");
      end if;
   end;

   Ser.Put_Line ("[DB  ] Verified SPARK Engine  : 8 Logical Shards across " &
                 "active CPU workers, Tenants 1 & 2 provisioned");
   Ser.Put_Line ("[READY] NakedKV Bare-Metal Appliance Ready (Serial & TCP :6379/:6380/:6381)");
   if NIC_Kind = NIC_Intel_E1000 then
      Dump_Physical_NIC_Status;
   end if;

   loop
      declare
         Net_Work : Boolean := False;
         Any_Work : Boolean := False;
         Now_Ms   : constant Tick_Type :=
           Tick_Type (NakedCore.Boot.Clock_Microseconds / 1_000);
      begin
         if NIC_Ready then
            for Drain in 1 .. 64 loop
               pragma Unreferenced (Drain);
               Poll_And_Process_Packet (Global_Inst, Global_Mgmt, Now_Ms, Net_Work);
               if Net_Work then
                  Any_Work := True;
               else
                  exit;
               end if;
            end loop;

            if Now_Ms >= Last_Sweep + 50 then
               Last_Sweep := Now_Ms;
               Sweep_Network_Timers (Global_Inst, Now_Ms);
               NakedKV_Scheduler.Refill_Tenant_Budgets
                 (Reg          => Global_Inst.Tenants,
                  Token_Refill => 10_000,
                  Byte_Refill  => 1_048_576,
                  Work_Quantum => 10_000_000);
            end if;
         end if;

         if (Watchdog_Cnt and 16#FF#) = 0 then
            Poll_Serial_Console (Active_Cores);
         end if;

         Watchdog_Cnt := Watchdog_Cnt + 1;
         if (Watchdog_Cnt and 16#FF#) = 0 then
            Pet_Watchdog;
         end if;

         if Any_Work then
            Idle_Streak  := 0;
            BSP_Busy_Cnt := BSP_Busy_Cnt + 1;
         else
            BSP_Idle_Cnt := BSP_Idle_Cnt + 1;
            if Idle_Streak < 10_000 then
               Idle_Streak := Idle_Streak + 1;
            end if;
            if Idle_Streak < 256 then
               NakedCore.CPU.Pause;
            elsif Idle_Streak < 4_096 then
               for P in 1 .. 16 loop
                  pragma Unreferenced (P);
                  NakedCore.CPU.Pause;
               end loop;
            else
               for P in 1 .. 64 loop
                  pragma Unreferenced (P);
                  NakedCore.CPU.Pause;
               end loop;
            end if;
         end if;

         if Now_Ms >= Last_HUD_Ms + 1_000 then
            declare
               Dt : constant Unsigned_64 := Unsigned_64 (Now_Ms - Last_HUD_Ms);
            begin
               Last_HUD_Ms := Now_Ms;
               Render_Live_HUD
                 (Now_Ms       => Now_Ms,
                  Delta_Ms     => Dt,
                  Total_RAM_B  => Unsigned_64 (HW_Sum.Usable_RAM_Bytes),
                  Active_Cores => Active_Cores,
                  Local_IP     => Local_IP);
            end;
         end if;
      end;
   end loop;
end NakedKV_Main;
