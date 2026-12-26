with System.Machine_Code;
with NakedCore;
with NakedCore.Boot;
with NakedCore.Drivers.Serial;
with NakedCore.Drivers.FB_Console;
with NakedCore.Drivers.PCI;
with NakedCore.Arch.X86_64.IO;       use NakedCore.Arch.X86_64.IO;
with NakedCore.Arch.X86_64.Platform;
with NakedKV_E1000;                  use NakedKV_E1000;
with NakedKV_Watchdog;               use NakedKV_Watchdog;

package body NakedKV_HW_Ext is

   package Ser  renames NakedCore.Drivers.Serial;
   package FBC  renames NakedCore.Drivers.FB_Console;
   package PCI  renames NakedCore.Drivers.PCI;
   package Plat renames NakedCore.Arch.X86_64.Platform;

   --  Cached Intel thermal / RAPL state (strictly guarded by CPUID checks)
   Telem_Checked  : Boolean     := False;
   Telem_Is_Intel : Boolean     := False;
   Telem_Has_Temp : Boolean     := False;
   Telem_TjMax    : Natural     := 100;
   Telem_ESU      : Natural     := 0;
   Telem_Last_Eng : Unsigned_64 := 0;
   Telem_Last_Us  : Unsigned_64 := 0;
   Telem_Have_Eng : Boolean     := False;

   procedure CPUID_Query
     (Leaf : Unsigned_32;
      Sub  : Unsigned_32;
      EAX  : out Unsigned_32;
      EBX  : out Unsigned_32;
      ECX  : out Unsigned_32;
      EDX  : out Unsigned_32)
   is
      A, B, C, D : Unsigned_32;
   begin
      System.Machine_Code.Asm
        ("cpuid",
         Outputs  =>
           (Unsigned_32'Asm_Output ("=a", A),
            Unsigned_32'Asm_Output ("=b", B),
            Unsigned_32'Asm_Output ("=c", C),
            Unsigned_32'Asm_Output ("=d", D)),
         Inputs   =>
           (Unsigned_32'Asm_Input ("a", Leaf),
            Unsigned_32'Asm_Input ("c", Sub)),
         Volatile => True);
      EAX := A; EBX := B; ECX := C; EDX := D;
   end CPUID_Query;

   function RDMSR (MSR : Unsigned_32) return Unsigned_64 is
      Lo, Hi : Unsigned_32;
   begin
      System.Machine_Code.Asm
        ("rdmsr",
         Outputs  =>
           (Unsigned_32'Asm_Output ("=a", Lo),
            Unsigned_32'Asm_Output ("=d", Hi)),
         Inputs   => Unsigned_32'Asm_Input ("c", MSR),
         Volatile => True);
      return Shift_Left (Unsigned_64 (Hi), 32) or Unsigned_64 (Lo);
   end RDMSR;

   procedure WRMSR (MSR : Unsigned_32; Val : Unsigned_64) is
      Lo : constant Unsigned_32 := Unsigned_32 (Val and 16#FFFF_FFFF#);
      Hi : constant Unsigned_32 := Unsigned_32 (Shift_Right (Val, 32) and 16#FFFF_FFFF#);
   begin
      System.Machine_Code.Asm
        ("wrmsr",
         Inputs   =>
           (Unsigned_32'Asm_Input ("c", MSR),
            Unsigned_32'Asm_Input ("a", Lo),
            Unsigned_32'Asm_Input ("d", Hi)),
         Volatile => True);
   end WRMSR;

   NC_Boot_Magic : Unsigned_64
     with Import, Convention => C, External_Name => "nc_boot_magic";
   NC_Boot_Info_Addr : Unsigned_64
     with Import, Convention => C, External_Name => "nc_boot_info_addr";

   MB2_Bootloader_Magic : constant Unsigned_64 := 16#36D7_6289#;
   PVH_Bootloader_Magic : constant Unsigned_64 := 16#336E_C578#;

   function Scan_Node_ID_In_CString
     (Str_Phys : Unsigned_64;
      Max_Len  : Natural) return Node_ID
   is
      Pos : Natural := 0;
   begin
      if Str_Phys = 0 or else Max_Len < 6 then
         return 1;
      end if;
      while Pos + 5 < Max_Len loop
         declare
            C0 : constant Unsigned_8 := Mem_Read_8 (Str_Phys + Unsigned_64 (Pos));
         begin
            exit when C0 = 0;
            if C0 = Character'Pos ('n')
              and then Mem_Read_8 (Str_Phys + Unsigned_64 (Pos + 1)) = Character'Pos ('o')
              and then Mem_Read_8 (Str_Phys + Unsigned_64 (Pos + 2)) = Character'Pos ('d')
              and then Mem_Read_8 (Str_Phys + Unsigned_64 (Pos + 3)) = Character'Pos ('e')
              and then Mem_Read_8 (Str_Phys + Unsigned_64 (Pos + 4)) = Character'Pos ('=')
            then
               declare
                  D : constant Unsigned_8 := Mem_Read_8 (Str_Phys + Unsigned_64 (Pos + 5));
               begin
                  if D in Character'Pos ('1') .. Character'Pos ('8') then
                     declare
                        Val : constant Natural := Natural (D - Character'Pos ('0'));
                     begin
                        if Val in 1 .. Max_Cluster_Nodes then
                           return Node_ID (Val);
                        end if;
                     end;
                  end if;
               end;
            end if;
         end;
         Pos := Pos + 1;
      end loop;
      return 1;
   end Scan_Node_ID_In_CString;

   function Discover_Boot_Node_ID return Node_ID is
      Info_Phys : constant Unsigned_64 := NC_Boot_Info_Addr;
   begin
      if Info_Phys = 0 then
         return 1;
      end if;

      if (NC_Boot_Magic and 16#FFFF_FFFF#) = MB2_Bootloader_Magic then
         declare
            Total_Size : constant Unsigned_32 := Mem_Read_32 (Info_Phys);
            Off        : Unsigned_64          := 8;
         begin
            if Total_Size >= 16 and then Total_Size <= 1_048_576 then
               while Off + 8 <= Unsigned_64 (Total_Size) loop
                  declare
                     Tag_Type : constant Unsigned_32 := Mem_Read_32 (Info_Phys + Off);
                     Tag_Size : constant Unsigned_32 := Mem_Read_32 (Info_Phys + Off + 4);
                  begin
                     exit when Tag_Type = 0 or else Tag_Size < 8;
                     if Tag_Type = 1 and then Tag_Size >= 14 then
                        return Scan_Node_ID_In_CString
                          (Info_Phys + Off + 8, Natural (Tag_Size - 8));
                     end if;
                     Off := Off + ((Unsigned_64 (Tag_Size) + 7) and not 7);
                  end;
               end loop;
            end if;
         end;
      elsif (NC_Boot_Magic and 16#FFFF_FFFF#) = PVH_Bootloader_Magic then
         declare
            Cmd_Phys : constant Unsigned_64 := Mem_Read_64 (Info_Phys + 24);
         begin
            return Scan_Node_ID_In_CString (Cmd_Phys, 256);
         end;
      end if;

      return 1;
   end Discover_Boot_Node_ID;

   procedure Scan_IPv4_In_CString
     (Str_Phys : Unsigned_64;
      Max_Len  : Natural;
      IP_Out   : out Byte_Array;
      Found    : out Boolean)
   is
      Pos : Natural := 0;
   begin
      IP_Out := (others => 0);
      Found  := False;
      if Str_Phys = 0 or else Max_Len < 10 or else IP_Out'Length < 4 then
         return;
      end if;

      while Pos + 9 < Max_Len loop
         declare
            C0 : constant Unsigned_8 := Mem_Read_8 (Str_Phys + Unsigned_64 (Pos));
         begin
            exit when C0 = 0;
            if (Pos = 0 or else Mem_Read_8 (Str_Phys + Unsigned_64 (Pos - 1)) = Character'Pos (' '))
              and then C0 = Character'Pos ('i')
              and then Mem_Read_8 (Str_Phys + Unsigned_64 (Pos + 1)) = Character'Pos ('p')
              and then Mem_Read_8 (Str_Phys + Unsigned_64 (Pos + 2)) = Character'Pos ('=')
            then
               declare
                  Q      : Natural := Pos + 3;
                  Octets : array (1 .. 4) of Natural := (others => 0);
                  Ok     : Boolean := True;
               begin
                  for O in 1 .. 4 loop
                     declare
                        Digits_Cnt : Natural := 0;
                        Val        : Natural := 0;
                     begin
                        while Q < Max_Len loop
                           declare
                              Ch : constant Unsigned_8 := Mem_Read_8 (Str_Phys + Unsigned_64 (Q));
                           begin
                              exit when Ch < Character'Pos ('0') or else Ch > Character'Pos ('9');
                              Val := Val * 10 + Natural (Ch - Character'Pos ('0'));
                              Digits_Cnt := Digits_Cnt + 1;
                              if Val > 255 or else Digits_Cnt > 3 then
                                 Ok := False;
                                 exit;
                              end if;
                              Q := Q + 1;
                           end;
                        end loop;

                        if Digits_Cnt = 0 or else not Ok then
                           Ok := False;
                           exit;
                        end if;
                        Octets (O) := Val;

                        if O < 4 then
                           if Q >= Max_Len
                             or else Mem_Read_8 (Str_Phys + Unsigned_64 (Q)) /= Character'Pos ('.')
                           then
                              Ok := False;
                              exit;
                           end if;
                           Q := Q + 1;
                        end if;
                     end;
                  end loop;

                  if Ok then
                     for O in 1 .. 4 loop
                        IP_Out (IP_Out'First + O - 1) := Byte (Octets (O));
                     end loop;
                     Found := True;
                     return;
                  end if;
               end;
            end if;
         end;
         Pos := Pos + 1;
      end loop;
   end Scan_IPv4_In_CString;

   procedure Discover_Boot_IPv4
     (IP_Out : out Byte_Array;
      Found  : out Boolean)
   is
      Info_Phys : constant Unsigned_64 := NC_Boot_Info_Addr;
   begin
      IP_Out := (others => 0);
      Found  := False;
      if Info_Phys = 0 then
         return;
      end if;

      if (NC_Boot_Magic and 16#FFFF_FFFF#) = MB2_Bootloader_Magic then
         declare
            Total_Size : constant Unsigned_32 := Mem_Read_32 (Info_Phys);
            Off        : Unsigned_64          := 8;
         begin
            if Total_Size >= 16 and then Total_Size <= 1_048_576 then
               while Off + 8 <= Unsigned_64 (Total_Size) loop
                  declare
                     Tag_Type : constant Unsigned_32 := Mem_Read_32 (Info_Phys + Off);
                     Tag_Size : constant Unsigned_32 := Mem_Read_32 (Info_Phys + Off + 4);
                  begin
                     exit when Tag_Type = 0 or else Tag_Size < 8;
                     if Tag_Type = 1 and then Tag_Size >= 18 then
                        Scan_IPv4_In_CString
                          (Info_Phys + Off + 8, Natural (Tag_Size - 8), IP_Out, Found);
                        return;
                     end if;
                     Off := Off + ((Unsigned_64 (Tag_Size) + 7) and not 7);
                  end;
               end loop;
            end if;
         end;
      elsif (NC_Boot_Magic and 16#FFFF_FFFF#) = PVH_Bootloader_Magic then
         declare
            Cmd_Phys : constant Unsigned_64 := Mem_Read_64 (Info_Phys + 24);
         begin
            Scan_IPv4_In_CString (Cmd_Phys, 256, IP_Out, Found);
         end;
      end if;
   end Discover_Boot_IPv4;

   procedure Scan_Max_Conns_In_CString
     (Cmd_Phys : Unsigned_64;
      Max_Len  : Natural;
      Max_Out  : out Natural;
      Found    : out Boolean)
   is
      Key : constant String := "maxconns=";
   begin
      Max_Out := 0;
      Found   := False;
      if Cmd_Phys = 0 or else Max_Len < Key'Length + 1 then
         return;
      end if;
      for Off in 0 .. Max_Len - Key'Length - 1 loop
         declare
            Ch0 : constant Unsigned_8 := Mem_Read_8 (Cmd_Phys + Unsigned_64 (Off));
            Hit : Boolean := True;
         begin
            exit when Ch0 = 0;
            for K in Key'Range loop
               if Mem_Read_8 (Cmd_Phys + Unsigned_64 (Off + (K - Key'First)))
                  /= Unsigned_8 (Character'Pos (Key (K)))
               then
                  Hit := False;
                  exit;
               end if;
            end loop;
            if Hit then
               declare
                  Idx : Natural := Off + Key'Length;
                  Val : Unsigned_64 := 0;
                  Dig : Natural := 0;
               begin
                  while Idx < Max_Len and then Dig < 9 loop
                     declare
                        B : constant Unsigned_8 := Mem_Read_8 (Cmd_Phys + Unsigned_64 (Idx));
                     begin
                        exit when B < Character'Pos ('0') or else B > Character'Pos ('9');
                        Val := Val * 10 + Unsigned_64 (B - Character'Pos ('0'));
                        Dig := Dig + 1;
                        Idx := Idx + 1;
                     end;
                  end loop;
                  if Dig > 0 and then Val > 0 and then Val <= Unsigned_64 (Natural'Last) then
                     Max_Out := Natural (Val);
                     Found   := True;
                  end if;
                  return;
               end;
            end if;
         end;
      end loop;
   end Scan_Max_Conns_In_CString;

   procedure Discover_Boot_Max_Conns
     (Max_Out : out Natural;
      Found   : out Boolean)
   is
      Info_Phys : constant Unsigned_64 := NC_Boot_Info_Addr;
   begin
      Max_Out := 0;
      Found   := False;
      if Info_Phys = 0 then
         return;
      end if;
      if (NC_Boot_Magic and 16#FFFF_FFFF#) = MB2_Bootloader_Magic then
         declare
            Total_Size : constant Unsigned_32 := Mem_Read_32 (Info_Phys);
            Off        : Unsigned_64          := 8;
         begin
            if Total_Size >= 16 and then Total_Size <= 1_048_576 then
               while Off + 8 <= Unsigned_64 (Total_Size) loop
                  declare
                     Tag_Type : constant Unsigned_32 := Mem_Read_32 (Info_Phys + Off);
                     Tag_Size : constant Unsigned_32 := Mem_Read_32 (Info_Phys + Off + 4);
                  begin
                     exit when Tag_Type = 0 or else Tag_Size < 8;
                     if Tag_Type = 1 and then Tag_Size >= 18 then
                        Scan_Max_Conns_In_CString
                          (Info_Phys + Off + 8, Natural (Tag_Size - 8), Max_Out, Found);
                        return;
                     end if;
                     Off := Off + ((Unsigned_64 (Tag_Size) + 7) and not 7);
                  end;
               end loop;
            end if;
         end;
      elsif (NC_Boot_Magic and 16#FFFF_FFFF#) = PVH_Bootloader_Magic then
         declare
            Cmd_Phys : constant Unsigned_64 := Mem_Read_64 (Info_Phys + 24);
         begin
            Scan_Max_Conns_In_CString (Cmd_Phys, 256, Max_Out, Found);
         end;
      end if;
   end Discover_Boot_Max_Conns;

   procedure Print_Platform_Boot_Details is
      Caps : constant Plat.Platform_Capabilities := Plat.Get_Capabilities;
   begin
      Ser.Put_Line ("[BOOT] CPU Architecture       : x86-64 (64-bit Long Mode, NakedCore W^X Paging)");
      Ser.Put_Line ("[BOOT] CPU Vendor             : " & Caps.CPU_Vendor);
      Ser.Put_String ("[BOOT] Detected Logical CPUs  : ");
      Ser.Put_U64 (NakedCore.Word_64 (Caps.Detected_Cores));
      Ser.Put_Line (" (via ACPI MADT)");
      Ser.Put_String ("[BOOT] Available Physical RAM : ");
      Ser.Put_U64 (Caps.Usable_RAM_Bytes / (1024 * 1024));
      Ser.Put_String (" MiB (");
      Ser.Put_U64 (Caps.Usable_RAM_Bytes);
      Ser.Put_Line (" bytes)");
      Ser.Put_String ("[BOOT] NUMA Nodes Discovered  : ");
      Ser.Put_U64 (NakedCore.Word_64 (Caps.NUMA_Nodes));
      Ser.New_Line;
      Ser.Put_String ("[BOOT] Local APIC Base        : ");
      Ser.Put_Hex_64 (Caps.LAPIC_Phys_Base);
      Ser.New_Line;
      if Caps.Has_NX then
         Ser.Put_Line ("[SEC ] Hardware Page Security : W^X Enforced (.text RO+X, .rodata RO+NX, .bss RW+NX, Null & Stack Guard Pages Unmapped)");
      else
         Ser.Put_Line ("[SEC ] Hardware Page Security : CR0.WP + Stack Guard Pages Active");
      end if;
      if Caps.Has_IOMMU then
         Ser.Put_String ("[SEC ] IOMMU (Intel VT-d)     : ACPI DMAR DRHD Discovered @ ");
         Ser.Put_Hex_64 (Caps.IOMMU_Phys_Base);
         Ser.New_Line;
      end if;
      Ser.Put_Line ("[SEC ] Hardware Watchdog      : IB700 Armed (Port 0x443)");
   end Print_Platform_Boot_Details;

   procedure Init_Watchdog is
   begin
      Init_Hardware_Watchdog;
   end Init_Watchdog;

   procedure Pet_Watchdog is
   begin
      Pet_Hardware_Watchdog;
   end Pet_Watchdog;

   procedure Disarm_Watchdog is
   begin
      Disarm_Hardware_Watchdog;
   end Disarm_Watchdog;

   procedure Try_Hardware_Entropy
     (Ok  : out Boolean;
      Rnd : out Unsigned_64)
   is
      HW : constant NakedCore.Boot.Hardware_Summary :=
        NakedCore.Boot.Get_Hardware_Summary;
   begin
      if HW.Has_RdRand then
         Try_RdRand (Rnd, Ok);
      else
         Ok  := False;
         Rnd := Read_TSC;
      end if;
   end Try_Hardware_Entropy;

   procedure Put_Hex_8 (V : Unsigned_8) is
      Hex : constant String (1 .. 16) := "0123456789ABCDEF";
   begin
      Ser.Put_Char (Hex (Natural (Shift_Right (V, 4) and 16#0F#) + 1));
      Ser.Put_Char (Hex (Natural (V and 16#0F#) + 1));
   end Put_Hex_8;

   procedure Put_Hex_16 (V : Unsigned_16) is
   begin
      Put_Hex_8 (Unsigned_8 (Shift_Right (V, 8) and 16#FF#));
      Put_Hex_8 (Unsigned_8 (V and 16#FF#));
   end Put_Hex_16;

   procedure Force_PCI_Power_D0 (Dev : PCI.PCI_Device_Info) is
      Cap_Ptr : Unsigned_8 := PCI.Config_Read_8 (Dev.Bus, Dev.Slot, Dev.Func, 16#34#);
      Seen    : Natural := 0;
   begin
      Cap_Ptr := Cap_Ptr and 16#FC#;
      while Cap_Ptr /= 0 and then Seen < 48 loop
         declare
            Cap_ID : constant Unsigned_8 :=
              PCI.Config_Read_8 (Dev.Bus, Dev.Slot, Dev.Func, Cap_Ptr);
         begin
            if Cap_ID = 16#01# then
               --  PCI Power Management Capability: PMCSR is at Cap_Ptr + 4
               declare
                  PMCSR : Unsigned_16 :=
                    PCI.Config_Read_16 (Dev.Bus, Dev.Slot, Dev.Func, Cap_Ptr + 4);
               begin
                  if (PMCSR and 16#0003#) /= 0 then
                     PMCSR := PMCSR and not Unsigned_16'(16#0003#);
                     PCI.Config_Write_16 (Dev.Bus, Dev.Slot, Dev.Func, Cap_Ptr + 4, PMCSR);
                     for Spin in 1 .. 100_000 loop
                        pragma Unreferenced (Spin);
                        CPU_Pause;
                     end loop;
                  end if;
               end;
               return;
            end if;
            Cap_Ptr := PCI.Config_Read_8 (Dev.Bus, Dev.Slot, Dev.Func, Cap_Ptr + 1) and 16#FC#;
         end;
         Seen := Seen + 1;
      end loop;
   end Force_PCI_Power_D0;

   procedure Try_Init_Physical_NIC
     (Found     : out Boolean;
      MMIO_Base : out Unsigned_64;
      IO_Base   : out Unsigned_16;
      MAC_Out   : out MAC_Address)
   is
      Devs    : PCI.PCI_Device_List;
      Count   : PCI.PCI_Device_Count;
      Net_Cnt : Natural := 0;
   begin
      Found     := False;
      MMIO_Base := 0;
      IO_Base   := 0;
      MAC_Out   := (others => 0);

      PCI.Enumerate_Bus (Devs, Count);
      for I in 1 .. Count loop
         if Devs (I).Present and then Devs (I).Class_Code = 16#02# then
            Net_Cnt := Net_Cnt + 1;
            if Devs (I).IO_BAR /= 0 and then IO_Base = 0 then
               IO_Base := Devs (I).IO_BAR;
            end if;
         end if;
      end loop;

      Ser.Put_String ("[PCI ] Total PCI Devices      : ");
      Ser.Put_U64 (NakedCore.Word_64 (Count));
      Ser.Put_String (", Network Controllers: ");
      Ser.Put_U64 (NakedCore.Word_64 (Net_Cnt));
      Ser.New_Line;

      for I in 1 .. Count loop
         if Devs (I).Present and then Devs (I).Class_Code = 16#02# then
            Ser.Put_String ("  -> PCI Net ");
            Put_Hex_8 (Devs (I).Bus);
            Ser.Put_Char (':');
            Put_Hex_8 (Devs (I).Slot);
            Ser.Put_Char ('.');
            Ser.Put_U64 (NakedCore.Word_64 (Devs (I).Func));
            Ser.Put_String (" VID=");
            Put_Hex_16 (Devs (I).Vendor_ID);
            Ser.Put_String (" DID=");
            Put_Hex_16 (Devs (I).Device_ID);
            Ser.Put_String (" Sub=");
            Put_Hex_8 (Devs (I).Subclass);
            Ser.Put_String (" MMIO=");
            Ser.Put_Hex_64 (NakedCore.Word_64 (Devs (I).MMIO_BAR));
            Ser.Put_String (" IO=0x");
            Put_Hex_16 (Devs (I).IO_BAR);
            Ser.New_Line;
         end if;
      end loop;

      for I in 1 .. Count loop
         if Devs (I).Present
           and then Devs (I).Vendor_ID = 16#8086#
           and then (Devs (I).Device_ID = 16#100E#
                     or else Devs (I).Device_ID = 16#100F#
                     or else Devs (I).Device_ID = 16#1004#
                     or else Devs (I).Device_ID = 16#10D3#
                     or else Devs (I).Device_ID = 16#0D4E#)
           and then Devs (I).MMIO_BAR /= 0
         then
            Ser.Put_Line ("[I219] Enabling PCI D0 + BusMaster/MMIO...");
            Force_PCI_Power_D0 (Devs (I));
            PCI.Enable_Bus_Master_And_Space (Devs (I));
            Init_Intel_E1000
              (MMIO_Base => Devs (I).MMIO_BAR,
               MAC_Out   => MAC_Out,
               Success   => Found,
               Is_I219   => (Devs (I).Device_ID = 16#0D4E#));
            if Found then
               MMIO_Base := Devs (I).MMIO_BAR;
               return;
            end if;
         end if;
      end loop;
   end Try_Init_Physical_NIC;

   procedure Physical_NIC_Poll_Receive
     (Frame_Out : out Byte_Array;
      Frame_Len : out Natural;
      Received  : out Boolean)
   is
   begin
      E1000_Poll_Receive_Frame (Frame_Out, Frame_Len, Received);
   end Physical_NIC_Poll_Receive;

   procedure Physical_NIC_Transmit
     (Frame_In  : Byte_Array;
      Frame_Len : Positive;
      Sent_OK   : out Boolean)
   is
   begin
      E1000_Transmit_Frame (Frame_In, Frame_Len, Sent_OK);
   end Physical_NIC_Transmit;

   procedure Dump_Physical_NIC_Status is
   begin
      E1000_Dump_Status_If_Changed;
   end Dump_Physical_NIC_Status;

   procedure Detect_NIC_HW_MultiQueue
     (HW_MQ       : out Boolean;
      Queue_Count : out Positive)
   is
      Devs  : PCI.PCI_Device_List;
      Count : PCI.PCI_Device_Count := 0;
   begin
      HW_MQ       := False;
      Queue_Count := 1;
      PCI.Enumerate_Bus (Devs, Count);
      for I in 1 .. Count loop
         if Devs (I).Present and then Devs (I).Class_Code = 16#02# then
            declare
               VID : constant Unsigned_16 := Devs (I).Vendor_ID;
               DID : constant Unsigned_16 := Devs (I).Device_ID;
            begin
               --  Multi-queue HW-RSS capable server NICs:
               --    Intel 82599 (10FB), X540 (1528), X550 (1563), X710 (1572),
               --    E810 (1593/159B), AWS ENA (1D0F:EC20).
               if (VID = 16#8086#
                   and then (DID = 16#10FB# or else DID = 16#1528#
                             or else DID = 16#1563# or else DID = 16#1572#
                             or else DID = 16#1593# or else DID = 16#159B#))
                 or else (VID = 16#1D0F# and then DID = 16#EC20#)
               then
                  HW_MQ       := True;
                  Queue_Count := 8;
                  return;
               end if;
            end;
         end if;
      end loop;
   end Detect_NIC_HW_MultiQueue;

   function Get_TCB_Arena_Base return Unsigned_64 is
   begin
      --  Start at 288 MiB physical RAM (leaves 80..288 MiB for 1M Net_Ctx + App_Conns)
      return 16#1200_0000#;
   end Get_TCB_Arena_Base;

   procedure Map_TCB_Arena
     (Base_Phys  : Unsigned_64;
      Size_Bytes : Unsigned_64;
      Success    : out Boolean)
   is
   begin
      Plat.Ensure_Physical_Mapped
        (Phys_Base  => Base_Phys,
         Size_Bytes => Size_Bytes,
         Is_MMIO    => False,
         Success    => Success);
   end Map_TCB_Arena;

   procedure Read_CPU_Telemetry
     (Temp_Valid  : out Boolean;
      Temp_C      : out Natural;
      Power_Valid : out Boolean;
      Power_MW    : out Unsigned_64)
   is
      A, B, C, D : Unsigned_32;
   begin
      Temp_Valid  := False;
      Temp_C      := 0;
      Power_Valid := False;
      Power_MW    := 0;

      if not Telem_Checked then
         Telem_Checked := True;
         --  Only probe Intel thermal/RAPL MSRs on real bare-metal GenuineIntel
         --  (skip when hypervisor bit CPUID.1:ECX[31] is set to avoid QEMU #GP).
         CPUID_Query (0, 0, A, B, C, D);
         if B = 16#756E_6547# and then D = 16#4965_6E69# and then C = 16#6C65_746E# then
            CPUID_Query (1, 0, A, B, C, D);
            if (C and 16#8000_0000#) = 0 then
               Telem_Is_Intel := True;
               CPUID_Query (6, 0, A, B, C, D);
               if (A and 16#0000_0040#) /= 0 then
                  Telem_Has_Temp := True;
                  declare
                     Tgt : constant Natural :=
                       Natural (Shift_Right (RDMSR (16#1A2#), 16) and 16#FF#);
                  begin
                     Telem_TjMax := (if Tgt in 50 .. 125 then Tgt else 100);
                  end;
               end if;
               --  If IA32_ENERGY_PERF_BIAS (0x1B0) is supported (CPUID.6:ECX[3]),
               --  hint power-efficiency bias (12/15) to avoid 98C idle turbo spin.
               if (C and 16#0000_0008#) /= 0 then
                  WRMSR (16#1B0#, 12);
               end if;
               declare
                  Units : constant Unsigned_64 := RDMSR (16#606#);
               begin
                  Telem_ESU := Natural (Shift_Right (Units, 8) and 16#1F#);
               end;
            end if;
         end if;
      end if;

      if not Telem_Is_Intel then
         return;
      end if;

      if Telem_Has_Temp then
         declare
            TS : constant Unsigned_64 := RDMSR (16#1B1#);
         begin
            if (TS and 16#8000_0000#) /= 0 then
               declare
                  Off : constant Natural :=
                    Natural (Shift_Right (TS, 16) and 16#7F#);
               begin
                  Temp_C := (if Off <= Telem_TjMax then Telem_TjMax - Off else 0);
                  Temp_Valid := True;
               end;
            end if;
         end;
      end if;

      if Telem_ESU <= 24 then
         declare
            Now_Us : constant Unsigned_64 :=
              Unsigned_64 (NakedCore.Boot.Clock_Microseconds);
            Eng    : constant Unsigned_64 := RDMSR (16#611#) and 16#FFFF_FFFF#;
         begin
            if Telem_Have_Eng and then Now_Us > Telem_Last_Us then
               declare
                  Delta_E  : constant Unsigned_64 :=
                    (Eng - Telem_Last_Eng) and 16#FFFF_FFFF#;
                  Delta_Us : constant Unsigned_64 := Now_Us - Telem_Last_Us;
                  --  Power (mW) = Delta_E * 10^9 / (Delta_Us * 2^ESU)
                  --  Use ms denominator to avoid Unsigned_64 overflow.
                  Delta_Ms : constant Unsigned_64 :=
                    (if Delta_Us >= 1_000 then Delta_Us / 1_000 else 1);
                  Denom    : constant Unsigned_64 :=
                    Shift_Left (Delta_Ms, Telem_ESU);
               begin
                  if Denom > 0 then
                     Power_MW := (Delta_E * 1_000_000) / Denom;
                     Power_Valid := True;
                  end if;
               end;
            end if;
            Telem_Last_Eng := Eng;
            Telem_Last_Us  := Now_Us;
            Telem_Have_Eng := True;
         end;
      end if;
   end Read_CPU_Telemetry;

   function Is_HUD_Active return Boolean is
   begin
      return FBC.Is_Active;
   end Is_HUD_Active;

   procedure Draw_HUD_Line
     (Line_Idx : Natural;
      Text     : String;
      Accent   : Boolean := False)
   is
   begin
      FBC.Draw_HUD_Line (Line_Idx, Text, Accent);
   end Draw_HUD_Line;

end NakedKV_HW_Ext;
