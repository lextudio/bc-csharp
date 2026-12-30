namespace Org.BouncyCastle.Crypto.Signers.SlhDsa;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

internal partial class HT {
	private readonly byte[] skSeed;

	private readonly byte[] pkSeed;

	internal SlhDsaEngine engine;

	internal WotsPlus wots;

	public HT(SlhDsaEngine engine, byte[] skSeed, byte[] pkSeed) {
		this.skSeed = skSeed;
		this.pkSeed = pkSeed;
		this.engine = engine;
		this.wots = new WotsPlus(engine);
	}

	/*
	 * Compute the hypertree public key (PK.root): the root of the top-layer XMSS tree.
	 * <p>
	 * Only key generation needs this. Signing already knows PK.root, so it must not be recomputed there:
	 * it costs a full XMSS tree build, i.e. about 1/d of the signing work.
	 */
	internal virtual byte[] PKGen() {
		Adrs adrs = new Adrs();
		adrs.SetLayerAddress(unchecked((uint)(engine.D - 1)));
		adrs.SetTreeAddress(unchecked((ulong)(0)));
		return Xmss_PKgen(skSeed, pkSeed, adrs);
	}

	internal virtual byte[] Sign(byte[] M, long idx_tree, int idx_leaf) {
		// init
		Adrs adrs = new Adrs();
		// sign
		// adrs.setType(ADRS.TREE);
		adrs.SetLayerAddress(unchecked((uint)(0)));
		adrs.SetTreeAddress(unchecked((ulong)(idx_tree)));
		SIG_Xmss SIG_tmp = xmss_sign(M, skSeed, idx_leaf, pkSeed, adrs);
		SIG_Xmss[] SIG_HT = new SIG_Xmss[engine.D];
		SIG_HT[0] = SIG_tmp;
		adrs.SetLayerAddress(unchecked((uint)(0)));
		adrs.SetTreeAddress(unchecked((ulong)(idx_tree)));
		byte[] root = xmss_pkFromSig(idx_leaf, SIG_tmp, M, pkSeed, adrs);
		for (int j = 1; j < engine.D; j++) {
			idx_leaf = (int)(idx_tree & ((1 << engine.HPrime) - 1));
			// least significant bits of idx_tree;
			idx_tree >>>= engine.HPrime;
			// most significant bits of idx_tree;
			adrs.SetLayerAddress(unchecked((uint)(j)));
			adrs.SetTreeAddress(unchecked((ulong)(idx_tree)));
			SIG_tmp = xmss_sign(root, skSeed, idx_leaf, pkSeed, adrs);
			SIG_HT[j] = SIG_tmp;
			if (j < engine.D - 1) {
				root = xmss_pkFromSig(idx_leaf, SIG_tmp, root, pkSeed, adrs);
			}
		}
		byte[][] totSigs = new byte[SIG_HT.Length][];
		for (int i = 0; i != totSigs.Length; i++) {
			totSigs[i] = Arrays.Concatenate(SIG_HT[i].sig, Arrays.Concatenate(SIG_HT[i].auth));
		}
		return Arrays.Concatenate(totSigs);
	}

	internal virtual byte[] Xmss_PKgen(byte[] skSeed, byte[] pkSeed, Adrs adrs) {
		return TreeHash(skSeed, 0, engine.HPrime, pkSeed, adrs);
	}

	// Input: index idx, XMSS signature SIG_XMSS = (sig || AUTH), n-byte message M, public seed PK.seed, address ADRS
	// Output: n-byte root value node[0]
	internal virtual byte[] xmss_pkFromSig(int idx, SIG_Xmss sig_xmss, byte[] M, byte[] pkSeed, Adrs paramAdrs) {
		Adrs adrs = new Adrs(paramAdrs);
		// compute WOTS+ pk from WOTS+ sig
		adrs.SetTypeAndClear(unchecked((uint)(Adrs.WotsHash)));
		adrs.SetKeyPairAddress(unchecked((uint)(idx)));
		byte[] sig = sig_xmss.GetWOTSSig();
		byte[][] AUTH = sig_xmss.GetXMSSAUTH();
		byte[] node0 = wots.PKFromSig(sig, M, pkSeed, adrs);
		byte[] node1 = null;
		// compute root from WOTS+ pk and AUTH
		adrs.SetTypeAndClear(unchecked((uint)(Adrs.Tree)));
		adrs.SetTreeIndex(unchecked((uint)(idx)));
		for (int k = 0; k < engine.HPrime; k++) {
			adrs.SetTreeHeight(unchecked((uint)(k + 1)));
			if ((idx & (1 << k)) == 0) {
				adrs.SetTreeIndex(unchecked((uint)(unchecked((int)(adrs.GetTreeIndex())) / 2)));
				node1 = engine.DoH(pkSeed, adrs, node0, AUTH[k]);
			}
			else {
				adrs.SetTreeIndex(unchecked((uint)((unchecked((int)(adrs.GetTreeIndex())) - 1) / 2)));
				node1 = engine.DoH(pkSeed, adrs, AUTH[k], node0);
			}
			node0 = node1;
		}
		return node0;
	}

	//    # Input: n-byte message M, secret seed SK.seed, index idx, public seed PK.seed,
	//    address ADRS
	//    # Output: XMSS signature SIG_XMSS = (sig || AUTH)
	internal virtual SIG_Xmss xmss_sign(byte[] M, byte[] skSeed, int idx, byte[] pkSeed, Adrs paramAdrs) {
		byte[][] AUTH = new byte[engine.HPrime][];
		Adrs adrs = new Adrs(paramAdrs);
		adrs.SetTypeAndClear(unchecked((uint)(Adrs.Tree)));
		adrs.SetLayerAddress(unchecked((uint)(paramAdrs.GetLayerAddress())));
		adrs.SetTreeAddress(unchecked((ulong)(paramAdrs.GetTreeAddress())));
		// build authentication path
		for (int j = 0; j < engine.HPrime; j++) {
			int k = (idx >>> j) ^ 1;
			AUTH[j] = TreeHash(skSeed, k << j, j, pkSeed, adrs);
		}
		adrs = new Adrs(paramAdrs);
		adrs.SetTypeAndClear(unchecked((uint)(Adrs.WotsHash)));
		adrs.SetKeyPairAddress(unchecked((uint)(idx)));
		byte[] sig = wots.Sign(M, skSeed, pkSeed, adrs);
		return new SIG_Xmss(sig, AUTH);
	}

	// Input: Secret seed SK.seed, start index s, target node height z, public seed PK.seed, address ADRS
	// Output: n-byte root node - top node on Stack
	internal virtual byte[] TreeHash(byte[] skSeed, int s, int z, byte[] pkSeed, Adrs adrsParam) {
		if ((s >>> z) << z != s) {
			return null;
		}
		LinkedList<NodeEntry> stack = new LinkedList<NodeEntry>();
		Adrs adrs = new Adrs(adrsParam);
		for (int idx = 0; idx < (1 << z); idx++) {
			adrs.SetTypeAndClear(unchecked((uint)(Adrs.WotsHash)));
			adrs.SetKeyPairAddress(unchecked((uint)(s + idx)));
			byte[] node = wots.PKGen(skSeed, pkSeed, adrs);
			adrs.SetTypeAndClear(unchecked((uint)(Adrs.Tree)));
			adrs.SetTreeHeight(unchecked((uint)(1)));
			adrs.SetTreeIndex(unchecked((uint)(s + idx)));
			int adrsTreeHeight = 1;
			int adrsTreeIndex = s + idx;
			// while ( Top node on Stack has same height as node )
			while (!stack.IsEmpty() && ((NodeEntry)stack.Get(0)).m_nodeHeight == adrsTreeHeight) {
				adrsTreeIndex = (adrsTreeIndex - 1) / 2;
				adrs.SetTreeIndex(unchecked((uint)(adrsTreeIndex)));
				NodeEntry current = ((NodeEntry)stack.Remove(0));
				node = engine.DoH(pkSeed, adrs, current.m_nodeValue, node);
				// topmost node is now one layer higher
				adrs.SetTreeHeight(unchecked((uint)(++adrsTreeHeight)));
			}
			stack.Add(0, new NodeEntry(node, unchecked((uint)(adrsTreeHeight))));
		}
		return ((NodeEntry)stack.Get(0)).m_nodeValue;
	}

	//    # Input: Message M, signature SIG_HT, public seed PK.seed, tree index idx_tree,
	//    leaf index idx_leaf, HT public key PK_HT.
	//    # Output: Boolean
	public virtual bool Verify(byte[] M, SIG_Xmss[] sig_ht, byte[] pkSeed, long idx_tree, int idx_leaf, byte[] PK_HT) {
		// init
		Adrs adrs = new Adrs();
		// verify
		SIG_Xmss SIG_tmp = sig_ht[0];
		adrs.SetLayerAddress(unchecked((uint)(0)));
		adrs.SetTreeAddress(unchecked((ulong)(idx_tree)));
		byte[] node = xmss_pkFromSig(idx_leaf, SIG_tmp, M, pkSeed, adrs);
		for (int j = 1; j < engine.D; j++) {
			idx_leaf = (int)(idx_tree & ((1 << engine.HPrime) - 1));
			// least significant bits of idx_tree;
			idx_tree >>>= engine.HPrime;
			// most significant bits of idx_tree;
			SIG_tmp = sig_ht[j];
			adrs.SetLayerAddress(unchecked((uint)(j)));
			adrs.SetTreeAddress(unchecked((ulong)(idx_tree)));
			node = xmss_pkFromSig(idx_leaf, SIG_tmp, node, pkSeed, adrs);
		}
		return Arrays.AreEqual(PK_HT, node);
	}
}
