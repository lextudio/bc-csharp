namespace Org.BouncyCastle.Pqc.Crypto.Sdith;

using Org.BouncyCastle.Sharpen;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;

/// <summary>
/// Tree-PRG used by SDitH-Hypercube to expand a root seed into a full binary
/// tree of seeds (see reference treeprg.c). Each child seed is derived as
/// </summary>
/// <remarks>
/// <code>
///     out[i] = SHA3(prefix=HASH_TREE || salt || iteration_le16 || node_idx_le16 || parent_seed)
/// </code>
/// truncated to seed_size bytes. The leaf-expand path expands a leaf seed plus
/// salt into (out_seed, out_rho); both are PARAM_seed_size bytes.
/// </remarks>
internal sealed partial class SDitHTreePrg {
	private readonly int hashBits;

	private readonly int seedSize;

	private readonly byte[] salt;

	internal SDitHTreePrg(int hashBits, int seedSize, byte[] salt) {
		this.hashBits = hashBits;
		this.seedSize = seedSize;
		this.salt = salt;
	}

	/// <summary>
	/// Expands n/2 input seeds into n output seeds. Each SHA3 call emits
	/// 2 * seedSize bytes (= the SHA3 digest size for the parameter set);
	/// those bytes are the two children of the input seed at the same index.
	/// </summary>
	internal void SeedExpand(byte[] outLevel, int outOff, byte[] inLevel, int inOff, int firstTweak, int iteration, int n) {
		if ((n & 1) != 0) {
			throw new System.ArgumentException("n must be even");
		}
		int tweak = firstTweak;
		byte[] vec = new byte[salt.Length + 2 + 2 + seedSize];
		JavaSystem.Arraycopy(salt, 0, vec, 0, salt.Length);
		Pack.ShortToLittleEndian((short)iteration, vec, salt.Length);
		for (int i = 0; i < n / 2; ++i) {
			Pack.ShortToLittleEndian((short)tweak, vec, salt.Length + 2);
			JavaSystem.Arraycopy(inLevel, inOff + i * seedSize, vec, salt.Length + 4, seedSize);
			byte[] hash = new byte[hashBits / 8];
			SDitHHash.OneShot(hashBits, SDitHHash.HASH_TREE, vec, 0, vec.Length, hash, 0);
			JavaSystem.Arraycopy(hash, 0, outLevel, outOff + (2 * i) * seedSize, 2 * seedSize);
			++tweak;
		}
	}

	/// <summary>
	/// Expand a leaf seed into (out_seed || out_rho). Matches sdith_tree_prg_leaf_expand.
	/// Not used by the hypercube cat1 sign path (which absorbs leaves directly via
	/// the engine's commitLeaf), but the reference exposes it so we keep it.
	/// </summary>
	internal void LeafExpand(byte[] inSeed, int inSeedOff, byte[] outSeed, int outSeedOff, byte[] outRho, int outRhoOff, int rhoSize) {
		byte[] @in = new byte[seedSize + salt.Length];
		JavaSystem.Arraycopy(inSeed, inSeedOff, @in, 0, seedSize);
		JavaSystem.Arraycopy(salt, 0, @in, seedSize, salt.Length);
		byte[] @out = new byte[seedSize + rhoSize];
		SDitHHash.OneShot(hashBits, SDitHHash.HASH_TREE, @in, 0, @in.Length, @out, 0);
		JavaSystem.Arraycopy(@out, 0, outSeed, outSeedOff, seedSize);
		JavaSystem.Arraycopy(@out, seedSize, outRho, outRhoOff, rhoSize);
	}
}
