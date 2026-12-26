------------------------------------------------------------------------------
--  NakedKV_RSS — Multi-Queue Receive Side Scaling (RSS) Flow Steering      --
--  Standard 40-byte Toeplitz hash (Intel X550/E810, AWS ENA, VirtIO-MQ).   --
--  Zero heap, instance-scoped context (no hidden globals).                 --
--  Automatically adapts to single-queue NICs (SW steering across cores)    --
--  and multi-queue RSS NICs (1:1 HW queue -> Owner Core affinity).         --
------------------------------------------------------------------------------
with Interfaces;     use Interfaces;
with NakedKV_Types;  use NakedKV_Types;

package NakedKV_RSS is

   Max_RSS_Queues : constant := 8;
   subtype RSS_Queue_ID    is Natural  range 0 .. Max_RSS_Queues - 1;
   subtype RSS_Queue_Count is Positive range 1 .. Max_RSS_Queues;
   subtype RSS_Key_Array   is Byte_Array (1 .. 40);

   type RSS_Queue_Stats is record
      Active          : Boolean     := False;
      Owner_Core      : Natural     := 0;
      Packets_Steered : Unsigned_64 := 0;
      Bytes_Steered   : Unsigned_64 := 0;
      TCP_Packets     : Unsigned_64 := 0;
      Non_TCP_Packets : Unsigned_64 := 0;
   end record;

   type RSS_Queue_Table is array (RSS_Queue_ID) of RSS_Queue_Stats;

   type RSS_Context is record
      Initialized   : Boolean         := False;
      HW_MultiQueue : Boolean         := False;
      Active_Queues : RSS_Queue_Count := 1;
      Key           : RSS_Key_Array   := (others => 0);
      Queues        : RSS_Queue_Table := (others => <>);
   end record;

   --  Standard Microsoft/Intel/ENA Toeplitz RSS default 40-byte key
   Default_RSS_Key : constant RSS_Key_Array :=
     (16#6D#, 16#5A#, 16#56#, 16#DA#, 16#25#, 16#5B#, 16#0E#, 16#C2#,
      16#41#, 16#67#, 16#25#, 16#3D#, 16#43#, 16#A3#, 16#8F#, 16#B0#,
      16#D0#, 16#CA#, 16#2B#, 16#CB#, 16#AE#, 16#7B#, 16#30#, 16#B4#,
      16#77#, 16#CB#, 16#2D#, 16#A3#, 16#80#, 16#30#, 16#F2#, 16#0C#,
      16#6A#, 16#42#, 16#B7#, 16#3B#, 16#BE#, 16#AC#, 16#01#, 16#FA#);

   procedure Init_RSS
     (Ctx             : out RSS_Context;
      Detected_Queues : Positive;
      Online_Cores    : Positive;
      HW_MultiQueue   : Boolean;
      Key             : RSS_Key_Array := Default_RSS_Key);

   function Toeplitz_Hash
     (Key   : RSS_Key_Array;
      Input : Byte_Array) return Unsigned_32;

   function Compute_Frame_RSS_Hash
     (Ctx       : RSS_Context;
      Frame     : Byte_Array;
      Frame_Len : Natural;
      Is_TCP    : out Boolean) return Unsigned_32;

   procedure Steer_Frame
     (Ctx       : in out RSS_Context;
      Frame     : Byte_Array;
      Frame_Len : Natural;
      Queue_Out : out RSS_Queue_ID);

end NakedKV_RSS;
