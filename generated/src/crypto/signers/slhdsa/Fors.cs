namespace Org.BouncyCastle.Crypto.Signers.SlhDsa;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

internal partial class Fors {
	internal SlhDsaEngine engine;

	public Fors(SlhDsaEngine engine) {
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
			adrs.SetTypeAndClear(unchecked((uint)(Adrs.ForsPrf)));
			adrs.SetKeyPairAddress(unchecked((uint)(unchecked((int)(adrsParam.GetKeyPairAddress())))));
			adrs.SetTreeHeight(unchecked((uint)(0)));
			adrs.SetTreeIndex(unchecked((uint)(s + idx)));
			byte[] sk = engine.Prf(pkSeed, skSeed, adrs);
			adrs.ChangeType(Adrs.ForsTree);
			byte[] node = engine.F(pkSeed, adrs, sk);
			Arrays.Clear(sk);
			adrs.SetTreeHeight(unchecked((uint)(1)));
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

	public virtual SIG_Fors[] Sign(byte[] md, byte[] skSeed, byte[] pkSeed, Adrs paramAdrs) {
		Adrs adrs = new Adrs(paramAdrs);
		Fors.IndexGenerator indexGenerator = new Fors.IndexGenerator(md, engine.A);
		SIG_Fors[] sig_fors = new SIG_Fors[engine.K];
		// compute signature elements
		for (int i = 0; i < engine.K; i++) {
			// get next index
			int idx = indexGenerator.NextIndex();
			// pick private key element
			adrs.SetTypeAndClear(unchecked((uint)(Adrs.ForsPrf)));
			adrs.SetKeyPairAddress(unchecked((uint)(unchecked((int)(paramAdrs.GetKeyPairAddress())))));
			adrs.SetTreeHeight(unchecked((uint)(0)));
			adrs.SetTreeIndex(unchecked((uint)((i << engine.A) + idx)));
			byte[] sk = engine.Prf(pkSeed, skSeed, adrs);
			adrs.ChangeType(Adrs.ForsTree);
			byte[][] authPath = new byte[engine.A][];
			// compute auth path
			for (int j = 0; j < engine.A; j++) {
				int s = (idx >>> j) ^ 1;
				authPath[j] = TreeHash(skSeed, (i << engine.A) + (s << j), j, pkSeed, adrs);
			}
			sig_fors[i] = new SIG_Fors(sk, authPath);
		}
		return sig_fors;
	}

	public virtual byte[] PKFromSig(SIG_Fors[] sig_fors, byte[] message, byte[] pkSeed, Adrs adrs) {
		byte[][] node = new byte[2][];
		byte[][] root = new byte[engine.K][];
		Fors.IndexGenerator indexGenerator = new Fors.IndexGenerator(message, engine.A);
		// compute roots
		for (int i = 0; i < engine.K; i++) {
			// get next index
			int idx = indexGenerator.NextIndex();
			// compute leaf
			byte[] sk = sig_fors[i].GetSK();
			adrs.SetTreeHeight(unchecked((uint)(0)));
			adrs.SetTreeIndex(unchecked((uint)((i << engine.A) + idx)));
			node[0] = engine.F(pkSeed, adrs, sk);
			// compute root from leaf and AUTH
			byte[][] authPath = sig_fors[i].GetAuthPath();
			adrs.SetTreeIndex(unchecked((uint)((i << engine.A) + idx)));
			for (int j = 0; j < engine.A; j++) {
				adrs.SetTreeHeight(unchecked((uint)(j + 1)));
				if ((idx & (1 << j)) == 0) {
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
		forspkADRS.SetTypeAndClear(unchecked((uint)(Adrs.ForsPK)));
		forspkADRS.SetKeyPairAddress(unchecked((uint)(unchecked((int)(adrs.GetKeyPairAddress())))));
		return engine.T_l(pkSeed, forspkADRS, Arrays.Concatenate(root));
	}

	/*
	 * Yields the FORS tree indices of a message digest one at a time: successive big-endian
	 * {@code bitsPerIndex}-bit values, as base_2b(md, a, k) (FIPS 205, Algorithm 4) computes them all at once.
	 * Only the last few bits read are kept, which suffices for bitsPerIndex up to 24 (FIPS 205 has a &lt;= 14).
	 */
	internal sealed partial class IndexGenerator {
		internal readonly byte[] message;

		internal readonly int m_bitsPerIndex;

		internal readonly int m_indexMask;

		internal int m_availableBits = 0;

		internal int m_messagePos = 0;

		internal int m_indexValue = 0;

		internal IndexGenerator(byte[] message, int bitsPerIndex) {
			this.message = message;
			this.m_bitsPerIndex = bitsPerIndex;
			this.m_indexMask = (1 << bitsPerIndex) - 1;
		}

		internal int NextIndex() {
			while (m_availableBits < m_bitsPerIndex) {
				m_availableBits += 8;
				m_indexValue = (m_indexValue << 8) | (message[m_messagePos++] & 0xFF);
			}
			m_availableBits -= m_bitsPerIndex;
			return (m_indexValue >>> m_availableBits) & m_indexMask;
		}
	}
}
