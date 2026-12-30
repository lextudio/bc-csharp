namespace Org.BouncyCastle.Pqc.Crypto.Sphincs;

using Org.BouncyCastle.Sharpen;

internal partial class Tree {
	internal partial class leafaddr {
		internal int level;

		internal long subtree;

		internal long subleaf;

		public leafaddr() {
		}

		public leafaddr(Tree.leafaddr leafaddr) {
			this.level = leafaddr.level;
			this.subtree = leafaddr.subtree;
			this.subleaf = leafaddr.subleaf;
		}
	}

	internal static void L_tree(HashFunctions hs, byte[] leaf, int leafOff, byte[] wots_pk, int pkOff, byte[] masks, int masksOff) {
		int l = Wots.WOTS_L;
		int i;
		int j = 0;
		for (i = 0; i < Wots.WOTS_LOG_L; i++) {
			for (j = 0; j < (l >>> 1); j++) {
				hs.Hash_2n_n_mask(wots_pk, pkOff + j * Sphincs256Config.HASH_BYTES, wots_pk, pkOff + j * 2 * Sphincs256Config.HASH_BYTES, masks, masksOff + i * 2 * Sphincs256Config.HASH_BYTES);
			}
			if ((l & 1) != 0) {
				JavaSystem.Arraycopy(wots_pk, pkOff + (l - 1) * Sphincs256Config.HASH_BYTES, wots_pk, pkOff + (l >>> 1) * Sphincs256Config.HASH_BYTES, Sphincs256Config.HASH_BYTES);
				l = (l >>> 1) + 1;
			}
			else {
				l = (l >>> 1);
			}
		}
		JavaSystem.Arraycopy(wots_pk, pkOff, leaf, leafOff, Sphincs256Config.HASH_BYTES);
	}

	internal static void Treehash(HashFunctions hs, byte[] node, int nodeOff, int height, byte[] sk, Tree.leafaddr leaf, byte[] masks, int masksOff) {
		Tree.leafaddr a = new Tree.leafaddr(leaf);
		int lastnode;
		int i;
		byte[] stack = new byte[(height + 1) * Sphincs256Config.HASH_BYTES];
		int[] stacklevels = new int[height + 1];
		int stackoffset = 0;
		lastnode = (int)(a.subleaf + (1 << height));
		for (; a.subleaf < lastnode; a.subleaf++) {
			Gen_leaf_wots(hs, stack, stackoffset * Sphincs256Config.HASH_BYTES, masks, masksOff, sk, a);
			stacklevels[stackoffset] = 0;
			stackoffset++;
			while (stackoffset > 1 && stacklevels[stackoffset - 1] == stacklevels[stackoffset - 2]) {
				//MASKS
				int maskoffset = 2 * (stacklevels[stackoffset - 1] + Wots.WOTS_LOG_L) * Sphincs256Config.HASH_BYTES;
				hs.Hash_2n_n_mask(stack, (stackoffset - 2) * Sphincs256Config.HASH_BYTES, stack, (stackoffset - 2) * Sphincs256Config.HASH_BYTES, masks, masksOff + maskoffset);
				stacklevels[stackoffset - 2]++;
				stackoffset--;
			}
		}
		for (i = 0; i < Sphincs256Config.HASH_BYTES; i++) {
			node[nodeOff + i] = stack[i];
		}
	}

	internal static void Gen_leaf_wots(HashFunctions hs, byte[] leaf, int leafOff, byte[] masks, int masksOff, byte[] sk, Tree.leafaddr a) {
		byte[] seed = new byte[Sphincs256Config.SEED_BYTES];
		byte[] pk = new byte[Wots.WOTS_L * Sphincs256Config.HASH_BYTES];
		Wots w = new Wots();
		Seed.Get_seed(hs, seed, 0, sk, a);
		w.Wots_pkgen(hs, pk, 0, seed, 0, masks, masksOff);
		L_tree(hs, leaf, leafOff, pk, 0, masks, masksOff);
	}
}
