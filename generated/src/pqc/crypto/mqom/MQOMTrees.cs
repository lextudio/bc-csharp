namespace Org.BouncyCastle.Pqc.Crypto.Mqom;

using Org.BouncyCastle.Sharpen;

/// <summary>
/// GGM-tree helpers for MQOM v2.1. Trees are represented as a flat node array
/// of size <c>FULL_TREE_SIZE + 1</c>; index 0 is unused (the "skipped root"),
/// the level-1 children are at positions 2 and 3 (with
/// <c>node[3] = node[2] XOR delta</c>) and leaves are
/// <c>node[N..2N-1]</c>.
/// </summary>
/// <remarks>
/// <para>The PartiallyExpand variant — used by the verifier — re-derives all leaves
/// except <c>lseed[i_star]</c> (which is returned as zero) from the
/// sibling path.
///
/// </para><para>Instances are not thread-safe — scratch buffers are reused across calls.</para>
/// </remarks>
internal sealed partial class MqomTrees {
	private readonly MqomSymmetric sym;

	private readonly int seedSize;

	private readonly int saltSize;

	private readonly int nbEvalsLog;

	private readonly int nbEvals;

	/* Scratch — sized at construction. */
	private readonly byte[] scratchTweakedSalt;

	// saltSize
	private readonly byte[][] scratchPartialNode;

	// [fullTreeSize+1][seedSize]
	private readonly bool[] scratchPartialMap;

	// [fullTreeSize+1]
	internal MqomTrees(MqomSymmetric sym) {
		this.sym = sym;
		this.seedSize = sym.GetSeedSize();
		this.saltSize = sym.GetSaltSize();
		this.nbEvalsLog = sym.GetParameters().NbEvalsLog;
		this.nbEvals = sym.GetParameters().NbEvals;
		this.scratchTweakedSalt = new byte[saltSize];
		int fullTreeSize = sym.GetParameters().FullTreeSize;
		this.scratchPartialNode = Arrays.New<byte>(fullTreeSize + 1, seedSize);
		this.scratchPartialMap = new bool[fullTreeSize + 1];
	}

	/// <summary>
	/// Expand the GGM tree for execution e, given salt, root seed and offset delta.
	/// <c>node</c> is a 2D buffer of shape [FULL_TREE_SIZE + 1][seedSize].
	/// <c>lseed</c> is a 2D buffer of shape [nbEvals][seedSize] receiving
	/// the leaves.
	/// </summary>
	internal void Expand(byte[] salt, byte[] rseed, int rseedOff, byte[] delta, int deltaOff, int e, byte[][] node, byte[][] lseed) {
		JavaSystem.Arraycopy(rseed, rseedOff, node[2], 0, seedSize);
		for (int i = 0; i < seedSize; i++) {
			node[3][i] = (byte)(((sbyte)node[2][i] ^ (sbyte)delta[deltaOff + i]) & 0xFF);
		}
		byte[] tweakedSalt = scratchTweakedSalt;
		for (int j = 1; j < nbEvalsLog; j++) {
			sym.TweakSalt(salt, tweakedSalt, 2, e, j - 1);
			object ctx = sym.EncKeySched(tweakedSalt, 0);
			int start = 1 << j;
			int end = 1 << (j + 1);
			for (int k = start; k < end; k++) {
				sym.SeedDerive(ctx, node[k], 0, node[2 * k], 0);
				for (int b = 0; b < seedSize; b++) {
					node[2 * k + 1][b] = (byte)(((sbyte)node[2 * k][b] ^ (sbyte)node[k][b]) & 0xFF);
				}
			}
		}
		for (int i = 0; i < nbEvals; i++) {
			JavaSystem.Arraycopy(node[nbEvals + i], 0, lseed[i], 0, seedSize);
		}
	}

	/// <summary>
	/// Extract the sibling path for the hidden leaf index <c>iStar</c> from
	/// a fully-expanded tree.
	/// </summary>
	internal void Open(byte[][] node, int iStar, byte[][] path) {
		int idx = nbEvals + iStar;
		for (int j = 0; j < nbEvalsLog; j++) {
			JavaSystem.Arraycopy(node[idx ^ 1], 0, path[j], 0, seedSize);
			idx >>>= 1;
		}
	}

	/// <summary>
	/// Re-derive all leaves except <c>lseed[iStar]</c> from the sibling
	/// path. <c>lseed[iStar]</c> is set to zero on return.
	/// </summary>
	internal void PartiallyExpand(byte[] salt, byte[][] path, int e, int iStar, byte[][] lseed) {
		byte[][] node = scratchPartialNode;
		bool[] nodeMap = scratchPartialMap;
		for (int i = 0; i < nodeMap.Length; i++) {
			nodeMap[i] = false;
		}
		int idx = nbEvals + iStar;
		for (int j = 0; j < nbEvalsLog; j++) {
			int sibling = idx ^ 1;
			JavaSystem.Arraycopy(path[j], 0, node[sibling], 0, seedSize);
			nodeMap[sibling] = true;
			idx >>>= 1;
		}
		byte[] tweakedSalt = scratchTweakedSalt;
		for (int j = 1; j < nbEvalsLog; j++) {
			sym.TweakSalt(salt, tweakedSalt, 2, e, j - 1);
			object ctx = sym.EncKeySched(tweakedSalt, 0);
			int start = 1 << j;
			int end = 1 << (j + 1);
			for (int k = start; k < end; k++) {
				if (!nodeMap[k]) {
					continue;
				}
				sym.SeedDerive(ctx, node[k], 0, node[2 * k], 0);
				for (int b = 0; b < seedSize; b++) {
					node[2 * k + 1][b] = (byte)(((sbyte)node[2 * k][b] ^ (sbyte)node[k][b]) & 0xFF);
				}
				nodeMap[2 * k] = true;
				nodeMap[2 * k + 1] = true;
			}
		}
		for (int i = 0; i < nbEvals; i++) {
			JavaSystem.Arraycopy(node[nbEvals + i], 0, lseed[i], 0, seedSize);
		}
		for (int b = 0; b < seedSize; b++) {
			lseed[iStar][b] = 0;
		}
	}
}
