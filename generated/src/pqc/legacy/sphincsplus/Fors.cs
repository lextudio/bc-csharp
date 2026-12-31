namespace Org.BouncyCastle.Pqc.Crypto.SphincsPlus;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

internal partial class Fors {
	internal SphincsPlusEngine engine;

	public Fors(SphincsPlusEngine engine) {
		this.engine = engine;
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
			adrs.SetTypeAndClear(unchecked((uint)(Adrs.FORS_PRF)));
			adrs.SetKeyPairAddress(unchecked((uint)(unchecked((int)(adrsParam.GetKeyPairAddress())))));
			adrs.SetTreeHeight(unchecked((uint)(0)));
			adrs.SetTreeIndex(unchecked((uint)(s + idx)));
			byte[] sk = engine.PRF(pkSeed, skSeed, adrs);
			adrs.ChangeType(Adrs.FORS_TREE);
			byte[] node = engine.F(pkSeed, adrs, sk);
			adrs.SetTreeHeight(unchecked((uint)(1)));
			int adrsTreeHeight = 1;
			int adrsTreeIndex = s + idx;
			// while ( Top node on Stack has same height as node )
			while (!stack.IsEmpty() && ((NodeEntry)stack.Get(0)).nodeHeight == adrsTreeHeight) {
				adrsTreeIndex = (adrsTreeIndex - 1) / 2;
				adrs.SetTreeIndex(unchecked((uint)(adrsTreeIndex)));
				NodeEntry current = ((NodeEntry)stack.Remove(0));
				node = engine.DoH(pkSeed, adrs, current.nodeValue, node);
				// topmost node is now one layer higher
				adrs.SetTreeHeight(unchecked((uint)(++adrsTreeHeight)));
			}
			stack.Add(0, new NodeEntry(node, unchecked((uint)(adrsTreeHeight))));
		}
		return ((NodeEntry)stack.Get(0)).nodeValue;
	}

	public virtual SIG_Fors[] Sign(byte[] md, byte[] skSeed, byte[] pkSeed, Adrs paramAdrs) {
		Adrs adrs = new Adrs(paramAdrs);
		int[] idxs = Message_to_idxs(md, engine.K, engine.A);
		SIG_Fors[] sig_fors = new SIG_Fors[engine.K];
		// compute signature elements
		int t = engine.T;
		for (int i = 0; i < engine.K; i++) {
			// get next index
			int idx = idxs[i];
			// pick private key element
			adrs.SetTypeAndClear(unchecked((uint)(Adrs.FORS_PRF)));
			adrs.SetKeyPairAddress(unchecked((uint)(unchecked((int)(paramAdrs.GetKeyPairAddress())))));
			adrs.SetTreeHeight(unchecked((uint)(0)));
			adrs.SetTreeIndex(unchecked((uint)(i * t + idx)));
			byte[] sk = engine.PRF(pkSeed, skSeed, adrs);
			adrs.ChangeType(Adrs.FORS_TREE);
			byte[][] authPath = new byte[engine.A][];
			// compute auth path
			for (int j = 0; j < engine.A; j++) {
				int s = (idx / (1 << j)) ^ 1;
				authPath[j] = TreeHash(skSeed, i * t + s * (1 << j), j, pkSeed, adrs);
			}
			sig_fors[i] = new SIG_Fors(sk, authPath);
		}
		return sig_fors;
	}

	public virtual byte[] PKFromSig(SIG_Fors[] sig_fors, byte[] message, byte[] pkSeed, Adrs adrs) {
		byte[][] node = new byte[2][];
		byte[][] root = new byte[engine.K][];
		int t = engine.T;
		int[] idxs = Message_to_idxs(message, engine.K, engine.A);
		// compute roots
		for (int i = 0; i < engine.K; i++) {
			// get next index
			int idx = idxs[i];
			// compute leaf
			byte[] sk = sig_fors[i].GetSK();
			adrs.SetTreeHeight(unchecked((uint)(0)));
			adrs.SetTreeIndex(unchecked((uint)(i * t + idx)));
			node[0] = engine.F(pkSeed, adrs, sk);
			// compute root from leaf and AUTH
			byte[][] authPath = sig_fors[i].GetAuthPath();
			adrs.SetTreeIndex(unchecked((uint)(i * t + idx)));
			for (int j = 0; j < engine.A; j++) {
				adrs.SetTreeHeight(unchecked((uint)(j + 1)));
				if (((idx / (1 << j)) % 2) == 0) {
					adrs.SetTreeIndex(unchecked((uint)(unchecked((int)(adrs.GetTreeIndex())) / 2)));
					node[1] = engine.DoH(pkSeed, adrs, node[0], authPath[j]);
				}
				else {
					adrs.SetTreeIndex(unchecked((uint)((unchecked((int)(adrs.GetTreeIndex())) - 1) / 2)));
					node[1] = engine.DoH(pkSeed, adrs, authPath[j], node[0]);
				}
				node[0] = node[1];
			}
			root[i] = node[0];
		}
		Adrs forspkADRS = new Adrs(adrs);
		// copy address to create FTS public key address
		forspkADRS.SetTypeAndClear(unchecked((uint)(Adrs.FORS_PK)));
		forspkADRS.SetKeyPairAddress(unchecked((uint)(unchecked((int)(adrs.GetKeyPairAddress())))));
		return engine.T_l(pkSeed, forspkADRS, Arrays.Concatenate(root));
	}

	/// <summary>
	/// Interprets m as SPX_FORS_HEIGHT-bit unsigned integers.
	/// Assumes m contains at least SPX_FORS_HEIGHT * SPX_FORS_TREES bits.
	/// Assumes indices has space for SPX_FORS_TREES integers.
	/// </summary>
	internal static int[] Message_to_idxs(byte[] msg, int fors_trees, int fors_height) {
		int offset = 0;
		int[] idxs = new int[fors_trees];
		for (int i = 0; i < fors_trees; i++) {
			idxs[i] = 0;
			for (int j = 0; j < fors_height; j++) {
				idxs[i] ^= (((sbyte)msg[offset >> 3] >> (offset & 0x7)) & 0x1) << j;
				offset++;
			}
		}
		return idxs;
	}
}
