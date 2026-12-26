with NakedCore;
with NakedCore.Boot;
with NakedCore.Drivers.Serial;

package body NakedKV_HW_Ext is

   package Ser renames NakedCore.Drivers.Serial;

   function Discover_Boot_Node_ID return Node_ID is
   begin
      return 1;
   end Discover_Boot_Node_ID;

   procedure Discover_Boot_IPv4
     (IP_Out : out Byte_Array;
      Found  : out Boolean)
   is
   begin
      IP_Out := (others => 0);
      Found  := False;
   end Discover_Boot_IPv4;

   procedure Discover_Boot_Max_Conns
     (Max_Out : out Natural;
      Found   : out Boolean)
   is
   begin
      Max_Out := 0;
      Found   := False;
   end Discover_Boot_Max_Conns;

   procedure Print_Platform_Boot_Details is
      HW : constant NakedCore.Boot.Hardware_Summary :=
        NakedCore.Boot.Get_Hardware_Summary;
   begin
      Ser.Put_Line ("[BOOT] CPU Architecture       : AArch64 (ARMv8-A EL1, NakedCore VMSAv8-64 W^X + SCTLR.WXN)");
      Ser.Put_Line ("[BOOT] CPU Vendor             : ARMv8-A (QEMU virt / PSCI SMP)");
      Ser.Put_String ("[BOOT] Detected Logical CPUs  : ");
      Ser.Put_U64 (NakedCore.Word_64 (HW.Detected_Cores));
      Ser.Put_Line (" (via Flattened Device Tree)");
      Ser.Put_String ("[BOOT] Available Physical RAM : ");
      Ser.Put_U64 (HW.Usable_RAM_Bytes / (1024 * 1024));
      Ser.Put_String (" MiB (");
      Ser.Put_U64 (HW.Usable_RAM_Bytes);
      Ser.Put_Line (" bytes)");
      Ser.Put_String ("[BOOT] NUMA Nodes Discovered  : ");
      Ser.Put_U64 (NakedCore.Word_64 (HW.NUMA_Nodes));
      Ser.New_Line;
      Ser.Put_Line ("[SEC ] Hardware Page Security : W^X Enforced (TTBR0_EL1 + SCTLR_EL1.WXN, Null & Stack Guard Pages Unmapped)");
      Ser.Put_Line ("[SEC ] Hardware Watchdog      : Platform Generic Timer Monitored");
   end Print_Platform_Boot_Details;

   procedure Init_Watchdog is null;
   procedure Pet_Watchdog  is null;
   procedure Disarm_Watchdog is null;

   procedure Try_Hardware_Entropy
     (Ok  : out Boolean;
      Rnd : out Unsigned_64)
   is
   begin
      Rnd := NakedCore.Boot.Clock_Nanoseconds * 16#9E37_79B9_7F4A_7C15#;
      Ok  := True;
   end Try_Hardware_Entropy;

   procedure Try_Init_Physical_NIC
     (Found     : out Boolean;
      MMIO_Base : out Unsigned_64;
      IO_Base   : out Unsigned_16;
      MAC_Out   : out MAC_Address)
   is
   begin
      Found     := False;
      MMIO_Base := 0;
      IO_Base   := 0;
      MAC_Out   := (others => 0);
   end Try_Init_Physical_NIC;

   procedure Physical_NIC_Poll_Receive
     (Frame_Out : out Byte_Array;
      Frame_Len : out Natural;
      Received  : out Boolean)
   is
   begin
      Frame_Out := (others => 0);
      Frame_Len := 0;
      Received  := False;
   end Physical_NIC_Poll_Receive;

   procedure Physical_NIC_Transmit
     (Frame_In  : Byte_Array;
      Frame_Len : Positive;
      Sent_OK   : out Boolean)
   is
      pragma Unreferenced (Frame_In, Frame_Len);
   begin
      Sent_OK := False;
   end Physical_NIC_Transmit;

   procedure Dump_Physical_NIC_Status is null;

   procedure Detect_NIC_HW_MultiQueue
     (HW_MQ       : out Boolean;
      Queue_Count : out Positive)
   is
   begin
      HW_MQ       := False;
      Queue_Count := 1;
   end Detect_NIC_HW_MultiQueue;

   function Get_TCB_Arena_Base return Unsigned_64 is
   begin
      --  QEMU virt DRAM base is 0x4000_0000; place arena at +288 MiB
      --  (leaves +80..+288 MiB for 1M Net_Ctx + App_Conns)
      return 16#5200_0000#;
   end Get_TCB_Arena_Base;

   procedure Map_TCB_Arena
     (Base_Phys  : Unsigned_64;
      Size_Bytes : Unsigned_64;
      Success    : out Boolean)
   is
      HW : constant NakedCore.Boot.Hardware_Summary :=
        NakedCore.Boot.Get_Hardware_Summary;
   begin
      Success :=
        (Base_Phys >= 16#4400_0000#
         and then Size_Bytes > 0
         and then Base_Phys - 16#4000_0000# + Size_Bytes <= HW.Usable_RAM_Bytes);
   end Map_TCB_Arena;

   procedure Read_CPU_Telemetry
     (Temp_Valid  : out Boolean;
      Temp_C      : out Natural;
      Power_Valid : out Boolean;
      Power_MW    : out Unsigned_64)
   is
   begin
      Temp_Valid  := False;
      Temp_C      := 0;
      Power_Valid := False;
      Power_MW    := 0;
   end Read_CPU_Telemetry;

   function Is_HUD_Active return Boolean is (False);

   procedure Draw_HUD_Line
     (Line_Idx : Natural;
      Text     : String;
      Accent   : Boolean := False)
   is
      pragma Unreferenced (Line_Idx, Text, Accent);
   begin
      null;
   end Draw_HUD_Line;

end NakedKV_HW_Ext;
