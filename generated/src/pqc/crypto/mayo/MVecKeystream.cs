namespace Org.BouncyCastle.Pqc.Crypto.Mayo;

using Org.BouncyCastle.Sharpen;
using AesEngine = Org.BouncyCastle.Crypto.Engines.AesEngine;
using IBlockCipher = Org.BouncyCastle.Crypto.IBlockCipher;
using KeyParameter = Org.BouncyCastle.Crypto.Parameters.KeyParameter;
using Nat = Org.BouncyCastle.Math.Raw.Nat;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;

/// <summary>
/// The AES-128-CTR keystream P1 and P2 are unpacked from, handed out a run of m-vectors at a time
/// so that a consumer reading them in the order they are produced need not hold them. The key
/// generator is one: its P1 * O walks the upper triangle row by row, which is the order the
/// triangle is stored in, so a row is all of P1 that has to exist at once. So is the signer, whose
/// row pass over P1 * V^t walks it the same way in either of its forms - it reads the whole of P1
/// and P2 once per ctr attempt, which is what <c>reset()</c> is for.
/// </summary>
/// <remarks>
/// <para>
/// A chunk holds a multiple of lcm(m_bytes, AES block size) bytes, so it is simultaneously a whole
/// number of AES blocks and a whole number of m-vectors and no vector straddles a chunk boundary;
/// that keeps the staging buffer at about a kilobyte and each chunk is unpacked while it is still
/// in cache. Unlike a one-shot expansion the last chunk is not shortened to the bytes still wanted
/// - a whole one is always produced, the surplus simply never handed out - so a stream reading from
/// the start of P1 stays block-aligned throughout and never assembles a partial block.
/// </para><para>
/// A stream may instead begin at an m-vector part way in, which is how verification and signing
/// read P2 while a second stream is still working through P1: P2 begins v(v+1)/2 m-vectors in, a
/// byte offset that is a whole number of AES blocks for MAYO-1 and MAYO-2 but four bytes past one
/// for MAYO-3 and fifteen for MAYO-5. Such a stream keeps the unused remainder of the straddled
/// block in <c>spill</c>. One 16-byte buffer serves for the life of the stream: a chunk is a
/// whole number of blocks, so every chunk of a given stream begins the same distance into a block,
/// and each block is still encrypted exactly once. Both of the branches that use it are dead for a
/// stream that starts at zero, which is the only kind key generation makes.
/// </para><para>
/// The keystream itself is the same construction UOVEngine's aesCtrPrng produces, down to
/// encrypting the counter block straight into the destination rather than running a CTR stream
/// cipher over zeros, and the counter is advanced here the way that method advances its own: the
/// block index written big-endian into the last four bytes of an otherwise zero block. What
/// differs is the shape, and it is why there is a second implementation rather than a shared one -
/// that method expands a whole span into an array it returns, while this hands out one run at a
/// time, resumes where it left off, rewinds, and may begin part way into a block. There is no
/// package below the exported API that both could take a helper from, and the four lines they
/// would share are not worth minting one for.</para>
/// </remarks>
internal sealed partial class MVecKeystream {
	/// <summary>
	/// Size the keystream chunk is grown to, from the smallest chunk that holds whole AES blocks
	/// and whole m-vectors alike. Large enough that the per-chunk work disappears against the AES
	/// calls, small enough to stay in L1.
	/// </summary>
	private const int CHUNK_TARGET_BYTES = 1024;

	private readonly IBlockCipher aesEngine;

	private readonly byte[] counter;

	private readonly byte[] chunk;

	private readonly byte[] spill;

	private readonly int bytesPerVec;

	private readonly int m;

	private readonly int mVecLimbs;

	private readonly int vecsPerChunk;

	private readonly int partial;

	private readonly int blockIndex0;

	private int blockIndex;

	private int spillOff;

	private int nextVec;

	/// <summary>A stream positioned at the first m-vector of P1.</summary>
	internal MVecKeystream(MayoParameters p, byte[] seed_pk) : this(p, seed_pk, 0) {
	}

	/// <summary>A stream positioned <c>vecOff</c> m-vectors in, counting from the first m-vector of P1.</summary>
	internal MVecKeystream(MayoParameters p, byte[] seed_pk, int vecOff) : this(KeySchedule(p, seed_pk), p.M, p.MVecLimbs, vecOff) {
	}

	/// <summary>
	/// A second stream over the same keystream as <c>src</c>, positioned <c>vecOff</c> m-vectors
	/// in. Verification and signing each open one: both read a row of P1 and the matching row of
	/// P2 together, and those are far apart in the one keystream the public seed produces. The
	/// vector size is <c>src</c>'s, so the two cannot disagree about where an m-vector ends.
	/// </summary>
	/// <remarks>
	/// The two share an AES key schedule, since it is the same seed and building it twice is two
	/// key expansions and the objects that carry them for one key. Nothing else is shared - the
	/// counter, the chunk and the spill block are each stream's own - and the engine holds no
	/// state between blocks, so the two may be read in any interleaving, which is what the row
	/// loop does.
	/// </remarks>
	internal MVecKeystream(MVecKeystream src, int vecOff) : this(src.aesEngine, src.m, src.mVecLimbs, vecOff) {
	}

	private MVecKeystream(IBlockCipher aesEngine, int m, int mVecLimbs, int vecOff) {
		this.aesEngine = aesEngine;
		this.m = m;
		this.mVecLimbs = mVecLimbs;
		bytesPerVec = m >> 1;
		int blockSize = aesEngine.GetBlockSize();
		// 16 bytes for AES
		// the counter block: its first blockSize - 4 bytes are the zero nonce and never change
		counter = new byte[blockSize];
		spill = new byte[blockSize];
		// chunk = lcm(bytesPerVec, blockSize), grown to CHUNK_TARGET_BYTES, so chunks align to both
		int gcd = bytesPerVec & -bytesPerVec;
		if (gcd > blockSize) {
			gcd = blockSize;
		}
		int chunkBytes = (bytesPerVec / gcd) * blockSize;
		while (chunkBytes < CHUNK_TARGET_BYTES) {
			chunkBytes <<= 1;
		}
		chunk = new byte[chunkBytes];
		vecsPerChunk = chunkBytes / bytesPerVec;
		// The block holding the requested m-vector, and how far into that block it begins.
		int byteOff = vecOff * bytesPerVec;
		blockIndex0 = byteOff / blockSize;
		partial = byteOff % blockSize;
		Reset();
	}

	/// <summary>An AES-128 engine keyed on the public seed.</summary>
	/// <remarks>
	/// The keystream is AES-128-CTR with an all-zero IV, so the counter starts at zero and
	/// increments big-endian; and because CTR's plaintext is all zeros the keystream is simply
	/// AES(counter), which is why the counter block is encrypted straight into the chunk rather
	/// than run through a CTR stream cipher and XOR-ed with zeros - that would also force a
	/// per-block copy. Byte-identical to SIC-mode CTR over zeros.
	/// </remarks>
	private static IBlockCipher KeySchedule(MayoParameters p, byte[] seed_pk) {
		IBlockCipher aesEngine = AesEngine.NewInstance();
		aesEngine.Init(true, new KeyParameter(seed_pk, 0, p.PkSeedBytes));
		return aesEngine;
	}

	/// <summary>
	/// Positions the stream at the m-vector it was made at, so that a caller with a use for the
	/// same run of the keystream more than once re-derives it rather than holding it: the signer
	/// reads the whole of P1 and P2 once per ctr attempt and keeps a row of each. Nothing but the
	/// position is reset - the AES key schedule is the one the constructor built - so this costs an
	/// assignment and, for a stream that begins part way into a block, the one encryption of that
	/// block.
	/// </summary>
	internal void Reset() {
		blockIndex = blockIndex0;
		spillOff = counter.Length;
		if (partial != 0) {
			NextBlock(spill, 0);
			spillOff = partial;
		}
		nextVec = vecsPerChunk;
		// empty, so the next call fills it
	}

	/// <summary>
	/// Unpacks the next <c>vecs</c> m-vectors of the keystream into <c>out</c>, starting at its
	/// first limb. Every caller wants the run at the head of a buffer of its own - a row of P1, a
	/// window of P2's rows - so where in <c>out</c> the run lands is not a parameter.
	/// </summary>
	internal void Next(long[] @out, int vecs) {
		int outOff = 0;
		while (vecs > 0) {
			if (nextVec == vecsPerChunk) {
				Fill();
			}
			int take = JavaMath.Min(vecs, vecsPerChunk - nextVec);
			Utils.UnpackMVecs(chunk, nextVec * bytesPerVec, @out, outOff, take, m);
			nextVec += take;
			outOff += take * mVecLimbs;
			vecs -= take;
		}
	}

	/// <summary>
	/// Exclusive-ors the next <c>runs * vecs</c> m-vectors of the keystream into <c>out</c>,
	/// in the order the keystream produces them, taking them <c>vecs</c> at a time through
	/// <c>scratch</c>.
	/// </summary>
	/// <param name="scratch">a buffer of at least <c>vecs</c> m-vectors</param>
	/// <param name="vecs">how many m-vectors to take at a time</param>
	/// <param name="runs">how many such runs</param>
	/// <param name="out">the accumulator, <c>runs * vecs</c> m-vectors of it from its first limb</param>
	/// <remarks>
	/// This is how the key generator adds P2 into L: what follows P1's upper triangle in the
	/// keystream is the whole of P2, v rows of o m-vectors, and it lands in the v * o m-vectors of
	/// L in that order. The run length is the caller's buffer and nothing else - a row of P1 is at
	/// most v m-vectors, so that is the buffer it holds, and P2 goes through it as o runs of v -
	/// which is why this loops rather than taking the whole of P2 in one call.
	/// </remarks>
	internal void XorNextTo(long[] scratch, int vecs, int runs, long[] @out) {
		int runLimbs = vecs * mVecLimbs;
		for (int i = 0, dst = 0; i < runs; i++, dst += runLimbs) {
			Next(scratch, vecs);
			Nat.XorTo64(runLimbs, (ulong[])(object)(scratch), 0, (ulong[])(object)(@out), dst);
		}
	}

	private void Fill() {
		int blockSize = counter.Length;
		int off = 0;
		if (spillOff != blockSize) {
			off = blockSize - spillOff;
			JavaSystem.Arraycopy(spill, spillOff, chunk, 0, off);
			spillOff = blockSize;
		}
		for (int end = chunk.Length - blockSize; off <= end; off += blockSize) {
			NextBlock(chunk, off);
		}
		if (off != chunk.Length) {
			NextBlock(spill, 0);
			spillOff = chunk.Length - off;
			JavaSystem.Arraycopy(spill, 0, chunk, off, spillOff);
		}
		nextVec = 0;
	}

	/// <summary>The next block of the keystream, encrypted straight into <c>out</c>.</summary>
	/// <remarks>
	/// The counter is the block index written big-endian into the last four bytes of the block,
	/// which is where a CTR counter incremented that many times from zero stands, and which is how
	/// UOVEngine's aesCtrPrng writes its own. Four bytes is more than this scheme can reach: the
	/// longest expansion is MAYO-5's P1 and P2, 841847 bytes, which even rounded up to whole
	/// chunks is under 53000 blocks against the 2^32 an index of this width holds.
	/// </remarks>
	private void NextBlock(byte[] @out, int outOff) {
		Pack.IntToBigEndian(blockIndex++, counter, counter.Length - 4);
		aesEngine.ProcessBlock(counter, 0, @out, outOff);
	}
}
