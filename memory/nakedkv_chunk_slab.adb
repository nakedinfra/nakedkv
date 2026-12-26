------------------------------------------------------------------------------
--  NakedKV_Chunk_Slab — Body (100% SPARK_Mode => On, Zero Heap, O(1))      --
------------------------------------------------------------------------------
pragma SPARK_Mode (On);

package body NakedKV_Chunk_Slab is

   procedure Init_Slab
     (A          : out Chunk_Slab_Allocator;
      Slot_Bytes : Positive;
      Max_RAM_B  : Unsigned_64)
   is
      Per_Chunk_B : constant Unsigned_64 :=
        Unsigned_64 (Slot_Bytes) * Unsigned_64 (Slots_Per_Chunk);
      Fit_Chunks  : Unsigned_64 := 0;
   begin
      if Per_Chunk_B > 0 then
         Fit_Chunks := Max_RAM_B / Per_Chunk_B;
      end if;
      if Fit_Chunks > Unsigned_64 (Max_Chunks) then
         Fit_Chunks := Unsigned_64 (Max_Chunks);
      end if;

      A := (Initialized   => True,
            Slot_Bytes    => Slot_Bytes,
            Max_Chunks_OK => Chunk_Count_Type (Fit_Chunks),
            Alloc_Chunks  => 0,
            Active_Slots  => 0,
            Peak_Chunks   => 0,
            Peak_Slots    => 0,
            Total_Allocs  => 0,
            Total_Frees   => 0,
            Reclaimed     => 0,
            Dir           => (others => (Allocated    => False,
                                         Active_Count => 0,
                                         Free_Head    => No_Free_Slot,
                                         Chunk_Gen    => 1)),
            Meta          => (others => (others => (In_Use     => False,
                                                    Owner      => No_Tenant,
                                                    Generation => 1,
                                                    Next_Free  => No_Free_Slot))));
   end Init_Slab;

   procedure Init_One_Chunk
     (A : in out Chunk_Slab_Allocator;
      C : Chunk_Index)
     with Pre  => Slab_Well_Formed (A)
                  and then A.Initialized
                  and then not A.Dir (C).Allocated
                  and then A.Alloc_Chunks < A.Max_Chunks_OK,
          Post => Slab_Well_Formed (A)
                  and then A.Initialized
                  and then A.Dir (C).Allocated
                  and then A.Dir (C).Active_Count = 0
                  and then A.Dir (C).Free_Head = 0
                  and then A.Alloc_Chunks = A'Old.Alloc_Chunks + 1
                  and then A.Active_Slots = A'Old.Active_Slots
   is
      Gen : constant Unsigned_32 := A.Dir (C).Chunk_Gen;
   begin
      for L in Local_Index loop
         A.Meta (C) (L).In_Use     := False;
         A.Meta (C) (L).Owner      := No_Tenant;
         A.Meta (C) (L).Generation := Gen;
         if L < Local_Index'Last then
            A.Meta (C) (L).Next_Free := L + 1;
         else
            A.Meta (C) (L).Next_Free := No_Free_Slot;
         end if;
         pragma Loop_Invariant (not A.Meta (C) (L).In_Use);
      end loop;

      A.Dir (C).Allocated    := True;
      A.Dir (C).Active_Count := 0;
      A.Dir (C).Free_Head    := 0;
      A.Alloc_Chunks         := A.Alloc_Chunks + 1;
      if A.Alloc_Chunks > A.Peak_Chunks then
         A.Peak_Chunks := A.Alloc_Chunks;
      end if;
   end Init_One_Chunk;

   procedure Alloc_Slot
     (A      : in out Chunk_Slab_Allocator;
      Owner  : Opt_Tenant_ID;
      Handle : out Slab_Handle;
      Ok     : out Boolean)
   is
      Target_C : Chunk_Index := 0;
      Found    : Boolean     := False;
   begin
      Handle := Null_Handle;
      Ok     := False;

      if A.Max_Chunks_OK = 0 then
         return;
      end if;

      --  Prefer an already-allocated chunk with a free slot (zero growth).
      for C in 0 .. A.Max_Chunks_OK - 1 loop
         if A.Dir (C).Allocated
           and then A.Dir (C).Free_Head < Slots_Per_Chunk
           and then A.Dir (C).Active_Count < Slots_Per_Chunk
           and then not A.Meta (C) (A.Dir (C).Free_Head).In_Use
         then
            Target_C := C;
            Found    := True;
            exit;
         end if;
      end loop;

      --  Otherwise grow one fresh chunk on demand from physical RAM budget.
      if not Found and then A.Alloc_Chunks < A.Max_Chunks_OK then
         for C in 0 .. A.Max_Chunks_OK - 1 loop
            if not A.Dir (C).Allocated then
               Init_One_Chunk (A, C);
               Target_C := C;
               Found    := True;
               exit;
            end if;
         end loop;
      end if;

      if not Found then
         return;
      end if;

      declare
         L : constant Local_Index := A.Dir (Target_C).Free_Head;
      begin
         if A.Meta (Target_C) (L).In_Use then
            return;
         end if;
         if A.Active_Slots >= Natural'Last then
            return;
         end if;

         A.Dir (Target_C).Free_Head       := A.Meta (Target_C) (L).Next_Free;
         A.Dir (Target_C).Active_Count    := A.Dir (Target_C).Active_Count + 1;
         A.Meta (Target_C) (L).In_Use     := True;
         A.Meta (Target_C) (L).Owner      := Owner;
         A.Meta (Target_C) (L).Next_Free  := No_Free_Slot;
         A.Active_Slots                   := A.Active_Slots + 1;
         if A.Active_Slots > A.Peak_Slots then
            A.Peak_Slots := A.Active_Slots;
         end if;
         if A.Total_Allocs < Unsigned_64'Last then
            A.Total_Allocs := A.Total_Allocs + 1;
         end if;

         Handle := (Valid      => True,
                    Chunk_Idx  => Target_C,
                    Local_Idx  => L,
                    Generation => A.Meta (Target_C) (L).Generation);
         Ok := True;
      end;
   end Alloc_Slot;

   procedure Free_Slot
     (A      : in out Chunk_Slab_Allocator;
      Handle : Slab_Handle;
      Freed  : out Boolean)
   is
      C : constant Chunk_Index := Handle.Chunk_Idx;
      L : constant Local_Index := Handle.Local_Idx;
   begin
      Freed := False;

      --  Strict handle, allocation, double-free & generation check.
      if not Is_Valid_Handle (A, Handle) then
         return;
      end if;
      if A.Dir (C).Active_Count = 0 or else A.Active_Slots = 0 then
         return;
      end if;

      --  Bump generation to invalidate every stale copy of this handle (UAF guard).
      if A.Meta (C) (L).Generation = Unsigned_32'Last then
         A.Meta (C) (L).Generation := 1;
      else
         A.Meta (C) (L).Generation := A.Meta (C) (L).Generation + 1;
      end if;

      A.Meta (C) (L).In_Use    := False;
      A.Meta (C) (L).Owner     := No_Tenant;
      A.Meta (C) (L).Next_Free := A.Dir (C).Free_Head;
      A.Dir (C).Free_Head      := L;
      A.Dir (C).Active_Count   := A.Dir (C).Active_Count - 1;
      A.Active_Slots           := A.Active_Slots - 1;
      if A.Total_Frees < Unsigned_64'Last then
         A.Total_Frees := A.Total_Frees + 1;
      end if;

      --  Auto-reclaim empty chunk so Available_Bytes grows back immediately.
      if A.Dir (C).Active_Count = 0 and then A.Alloc_Chunks > 0 then
         if A.Dir (C).Chunk_Gen = Unsigned_32'Last then
            A.Dir (C).Chunk_Gen := 1;
         else
            A.Dir (C).Chunk_Gen := A.Dir (C).Chunk_Gen + 1;
         end if;
         A.Dir (C).Allocated := False;
         A.Dir (C).Free_Head := No_Free_Slot;
         A.Alloc_Chunks      := A.Alloc_Chunks - 1;
         if A.Reclaimed < Unsigned_64'Last then
            A.Reclaimed := A.Reclaimed + 1;
         end if;
      end if;

      Freed := True;
   end Free_Slot;

end NakedKV_Chunk_Slab;
