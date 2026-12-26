------------------------------------------------------------------------------
--  NakedKV_Dynamic_Runtime — Live High-RAM Bridge for Dynamic Tenants & KV --
--                                                                          --
--  Places NakedKV_Dynamic_Tenants (~17 MiB) and NakedKV_Dynamic_KV (~94 MiB)--
--  in high physical RAM (0 bytes added to static W^X .bss).                --
--  Provides O(1) dynamic SET / GET / DEL with strict (Tenant_ID, Key)      --
--  isolation, lazy O(1) rate limiting, and instant chunk auto-reclamation. --
------------------------------------------------------------------------------
with Interfaces;              use Interfaces;
with NakedKV_Types;           use NakedKV_Types;
with NakedKV_Auth;            use NakedKV_Auth;
with NakedKV_RESP;            use NakedKV_RESP;
with NakedKV_Workers;         use NakedKV_Workers;

package NakedKV_Dynamic_Runtime is

   --  Map & initialize both dynamic slab arenas in high physical RAM.
   procedure Init_Dynamic_Runtime (Success : out Boolean);

   --  Provision a tenant slot inside the dynamic slab registry.
   --  Maps static Tenant_ID (1..16) -> dynamic Slab_Handle for O(1) lookup.
   procedure Register_Dynamic_Tenant
     (Tenant         : Tenant_ID;
      Quota_Slots    : Natural;
      Max_Conns      : Natural;
      Rate_Burst     : Unsigned_64;
      Refill_Per_Sec : Unsigned_64;
      Now_Ms         : Unsigned_64;
      Ok             : out Boolean);

   --  Attempt to execute plain 1-key SET/GET/DEL against the dynamic KV slab.
   --  Sets Handled=True when the command was handled (caller skips static KV).
   procedure Try_Execute_Dynamic_KV
     (Inst      : in out NakedKV_Instance;
      Sess      : Session_Context;
      Cmd       : Parsed_Command;
      Now_Ticks : Tick_Type;
      Resp      : out Encoded_Response;
      Handled   : out Boolean);

   --  Live telemetry accessors (O(1), zero locks/scans).
   function Dyn_Runtime_Ready return Boolean;
   function Dyn_Active_Tenants return Natural;
   function Dyn_Max_Tenants return Natural;
   function Dyn_Tenant_Chunks return Natural;
   function Dyn_Used_Keys return Natural;
   function Dyn_Max_Keys return Natural;
   function Dyn_KV_Chunks return Natural;
   function Dyn_KV_Alloc_Bytes return Unsigned_64;
   function Dyn_KV_Avail_Bytes return Unsigned_64;
   function Dyn_KV_Active_Bytes return Unsigned_64;

end NakedKV_Dynamic_Runtime;
