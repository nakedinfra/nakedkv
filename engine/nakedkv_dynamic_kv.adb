------------------------------------------------------------------------------
--  NakedKV_Dynamic_KV — Body (100% SPARK_Mode => On, O(1) Hash + Slab)     --
------------------------------------------------------------------------------
pragma SPARK_Mode (On);

package body NakedKV_Dynamic_KV is

   KV_Slot_Stride_Bytes : constant Positive := 384;

   function Hash_Tenant_Key
     (Tenant : Tenant_ID;
      Key    : Key_Type) return KV_Hash_Index
   is
      H : Unsigned_32 := 16#811C_9DC5#;
   begin
      H := (H xor Unsigned_32 (Tenant)) * 16#0100_0193#;
      H := (H xor Unsigned_32 (Key.Len)) * 16#0100_0193#;
      for I in 1 .. Key.Len loop
         H := (H xor Unsigned_32 (Key.Bytes (I))) * 16#0100_0193#;
      end loop;
      return KV_Hash_Index (H and KV_Hash_Mask);
   end Hash_Tenant_Key;

   function Keys_Match
     (E      : KV_Entry;
      Tenant : Tenant_ID;
      Key    : Key_Type) return Boolean
   is
   begin
      if not E.Occupied or else E.Tenant /= Tenant or else E.Key.Len /= Key.Len then
         return False;
      end if;
      for I in 1 .. Key.Len loop
         if E.Key.Bytes (I) /= Key.Bytes (I) then
            return False;
         end if;
      end loop;
      return True;
   end Keys_Match;

   procedure Init_Store
     (S         : out Dynamic_KV_Store;
      Max_RAM_B : Unsigned_64)
   is
   begin
      Init_Slab (S.Slab, Slot_Bytes => KV_Slot_Stride_Bytes, Max_RAM_B => Max_RAM_B);
      for C in Chunk_Index loop
         for L in Local_Index loop
            S.Data (C) (L).Occupied := False;
            S.Data (C) (L).Tenant   := No_Tenant;
            S.Data (C) (L).Key.Len  := 1;
            S.Data (C) (L).Val.Len  := 0;
         end loop;
      end loop;
      for B in KV_Hash_Index loop
         S.Buckets (B).State  := Bucket_Empty;
         S.Buckets (B).Handle := Null_Handle;
      end loop;
   end Init_Store;

   procedure Put
     (S       : in out Dynamic_KV_Store;
      Tenant  : Tenant_ID;
      Key     : Key_Type;
      Val     : Value_Type;
      Created : out Boolean;
      Ok      : out Boolean)
   is
      Start      : constant KV_Hash_Index := Hash_Tenant_Key (Tenant, Key);
      Idx        : KV_Hash_Index := Start;
      First_Tomb : Natural := KV_Hash_Size;
   begin
      Created := False;
      Ok      := False;

      for Probe in 1 .. KV_Hash_Size loop
         pragma Unreferenced (Probe);
         case S.Buckets (Idx).State is
            when Bucket_Empty =>
               exit;

            when Bucket_Tombstone =>
               if First_Tomb = KV_Hash_Size then
                  First_Tomb := Idx;
               end if;

            when Bucket_Used =>
               declare
                  H : constant Slab_Handle := S.Buckets (Idx).Handle;
               begin
                  if Is_Valid_Handle (S.Slab, H)
                    and then Keys_Match (S.Data (H.Chunk_Idx) (H.Local_Idx), Tenant, Key)
                  then
                     --  Overwrite existing key in place (0 extra RAM allocated).
                     S.Data (H.Chunk_Idx) (H.Local_Idx).Val := Val;
                     Created := False;
                     Ok      := True;
                     return;
                  end if;
               end;
         end case;

         if Idx = KV_Hash_Index'Last then
            Idx := 0;
         else
            Idx := Idx + 1;
         end if;
      end loop;

      declare
         Ins_Idx : constant KV_Hash_Index :=
           (if First_Tomb < KV_Hash_Size then KV_Hash_Index (First_Tomb) else Idx);
         H       : Slab_Handle;
         AllocOK : Boolean;
      begin
         if S.Buckets (Ins_Idx).State = Bucket_Used then
            return;
         end if;
         Alloc_Slot (S.Slab, Tenant, H, AllocOK);
         if not AllocOK then
            return;
         end if;

         S.Data (H.Chunk_Idx) (H.Local_Idx) :=
           (Occupied => True,
            Tenant   => Tenant,
            Key      => Key,
            Val      => Val);
         S.Buckets (Ins_Idx).State  := Bucket_Used;
         S.Buckets (Ins_Idx).Handle := H;
         Created := True;
         Ok      := True;
      end;
   end Put;

   procedure Get
     (S      : Dynamic_KV_Store;
      Tenant : Tenant_ID;
      Key    : Key_Type;
      Val    : out Value_Type;
      Found  : out Boolean)
   is
      Idx : KV_Hash_Index := Hash_Tenant_Key (Tenant, Key);
   begin
      Val   := (Len => 0, Bytes => (others => 0));
      Found := False;

      for Probe in 1 .. KV_Hash_Size loop
         pragma Unreferenced (Probe);
         case S.Buckets (Idx).State is
            when Bucket_Empty =>
               return;

            when Bucket_Tombstone =>
               null;

            when Bucket_Used =>
               declare
                  H : constant Slab_Handle := S.Buckets (Idx).Handle;
               begin
                  if Is_Valid_Handle (S.Slab, H)
                    and then Keys_Match (S.Data (H.Chunk_Idx) (H.Local_Idx), Tenant, Key)
                  then
                     Val   := S.Data (H.Chunk_Idx) (H.Local_Idx).Val;
                     Found := True;
                     return;
                  end if;
               end;
         end case;

         if Idx = KV_Hash_Index'Last then
            Idx := 0;
         else
            Idx := Idx + 1;
         end if;
      end loop;
   end Get;

   procedure Del
     (S       : in out Dynamic_KV_Store;
      Tenant  : Tenant_ID;
      Key     : Key_Type;
      Deleted : out Boolean)
   is
      Idx   : KV_Hash_Index := Hash_Tenant_Key (Tenant, Key);
      Freed : Boolean;
   begin
      Deleted := False;

      for Probe in 1 .. KV_Hash_Size loop
         pragma Unreferenced (Probe);
         case S.Buckets (Idx).State is
            when Bucket_Empty =>
               return;

            when Bucket_Tombstone =>
               null;

            when Bucket_Used =>
               declare
                  H : constant Slab_Handle := S.Buckets (Idx).Handle;
               begin
                  if Is_Valid_Handle (S.Slab, H)
                    and then Keys_Match (S.Data (H.Chunk_Idx) (H.Local_Idx), Tenant, Key)
                  then
                     S.Data (H.Chunk_Idx) (H.Local_Idx).Occupied := False;
                     S.Data (H.Chunk_Idx) (H.Local_Idx).Tenant   := No_Tenant;
                     S.Data (H.Chunk_Idx) (H.Local_Idx).Key.Len  := 1;
                     S.Data (H.Chunk_Idx) (H.Local_Idx).Val.Len  := 0;
                     S.Buckets (Idx).State  := Bucket_Tombstone;
                     S.Buckets (Idx).Handle := Null_Handle;
                     Free_Slot (S.Slab, H, Freed);
                     Deleted := Freed;
                     return;
                  end if;
               end;
         end case;

         if Idx = KV_Hash_Index'Last then
            Idx := 0;
         else
            Idx := Idx + 1;
         end if;
      end loop;
   end Del;

end NakedKV_Dynamic_KV;
