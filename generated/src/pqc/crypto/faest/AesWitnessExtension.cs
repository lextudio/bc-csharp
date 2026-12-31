namespace Org.BouncyCastle.Pqc.Crypto.Faest;

using Org.BouncyCastle.Sharpen;

/// <summary>
/// FAEST v2.0 "extend witness": pack the AES intermediate state into the
/// proof-input byte vector the VOLE-AES prover commits to.
/// </summary>
/// <remarks>
/// <para>
/// The packed witness has the following layout (matching the spec / the
/// reference implementation):
/// </para><list type="bullet">
///   <item><description>Key-schedule prefix (<c>Lke</c> bits, faest-ref aes.c:472):
///       <list type="bullet">
///         <item><description>FAEST mode: the first <c>nk</c> columns (the key itself) plus
///             <c>S_ke / 4</c> columns selected from the schedule at stride
///             4 (for &amp;lambda; &amp;isin; {128, 256}) or 6 (&amp;lambda; = 192).</description></item>
///         <item><description>FAEST-EM mode: the OWF secret key verbatim
///             (<c>λ / 8</c> bytes).</description></item>
///       </list>
///   </description></item>
///   <item><description>Per-block AES trace (<c>beta</c> blocks):
///       <list type="bullet">
///         <item><description>For each middle round <c>r</c> (1 &amp;le; r &lt; numRounds):
///             <list type="bullet">
///               <item><description>If <c>r</c> is odd: emit
///                   <c>FaestAES.invnorm</c> nibbles of consecutive byte
///                   pairs of the pre-SubBytes state (<c>blockWords * 2</c>
///                   bytes).</description></item>
///               <item><description>Then apply SubBytes &amp; ShiftRows.</description></item>
///               <item><description>If <c>r</c> is even: emit the raw state
///                   (<c>blockWords * 4</c> bytes).</description></item>
///               <item><description>Then apply MixColumns &amp; AddRoundKey.</description></item>
///             </list>
///         </description></item>
///         <item><description>The final round is not stored.</description></item>
///       </list>
///   </description></item>
/// </list>
/// Total output length is <c>params.getEll() / 8</c> bytes (the prover's
/// witness <c>w</c>).
/// <para>
/// In FAEST-EM mode <c>key</c> and <c>in</c> are swapped at the start:
/// the OWF is <c>AES(input).encrypt(key) XOR key</c>, so the AES round
/// function is keyed by <c>input</c>.
/// </para><para>
/// Source of truth: <c>aes_extend_witness</c>, aes.c:411.</para>
/// </remarks>
internal sealed partial class AesWitnessExtension {
	private AesWitnessExtension() {
	}

	/// <summary>
	/// Produce the packed witness for the given <c>(key, in)</c> pair under
	/// the supplied parameter set. Output length is <c>params.getEll() / 8</c>.
	/// </summary>
	internal static byte[] ExtendWitness(byte[] key, byte[] @in, FaestParameters @params) {
		int lambda = @params.Lambda;
		int ell = @params.Ell;
		int Ske = @params.GetSke();
		int numRounds = @params.GetR();
		int nk = lambda / 32;
		int Lke = @params.GetLke();
		int beta = @params.GetBeta();
		int blockWords;
		if (@params == FaestParameters.faest_em_192s || @params == FaestParameters.faest_em_192f) {
			blockWords = FaestAes.RIJNDAEL_BLOCK_WORDS_192;
		}
		else if (@params == FaestParameters.faest_em_256s || @params == FaestParameters.faest_em_256f) {
			blockWords = FaestAes.RIJNDAEL_BLOCK_WORDS_256;
		}
		else {
			blockWords = FaestAes.AES_BLOCK_WORDS;
		}
		// EM mode: key and input swap roles. The AES round function gets keyed
		// by what the caller passed as `in`, and `key` becomes the plaintext.
		byte[] aesKey;
		byte[] aesIn;
		if (@params.IsEm) {
			aesKey = @in;
			aesIn = key;
		}
		else {
			aesKey = key;
			aesIn = @in;
		}
		// Expand the round-key schedule.
		int keyWords = lambda / 32;
		byte[] roundKeys = new byte[(numRounds + 1) * blockWords * 4];
		FaestAes.ExpandKey(roundKeys, aesKey, 0, keyWords, blockWords, numRounds);
		byte[] w = new byte[(ell + 7) >>> 3];
		int wOff = 0;
		// Key-schedule prefix.
		if (!@params.IsEm) {
			// First nk columns = the original key bytes (already at the start of roundKeys).
			for (int i = 0; i < nk; ++i) {
				JavaSystem.Arraycopy(roundKeys, i * 4, w, wOff, 4);
				wOff += 4;
			}
			// Then S_ke/4 selected columns from the rest of the schedule.
			int stride = (lambda == 192) ? 6 : 4;
			int ik = nk;
			for (int j = 0; j < Ske / 4; ++j) {
				JavaSystem.Arraycopy(roundKeys, ik * 4, w, wOff, 4);
				wOff += 4;
				ik += stride;
			}
		}
		else {
			// EM mode: store the OWF secret key (= post-swap `aesIn` = pre-swap `key`).
			JavaSystem.Arraycopy(aesIn, 0, w, wOff, lambda / 8);
			wOff += lambda / 8;
		}
		if (wOff != Lke / 8) {
			throw new System.InvalidOperationException("key-schedule prefix length mismatch: expected " + (Lke / 8) + ", got " + wOff);
		}
		// First block (always present).
		wOff += EmitBlockTrace(w, wOff, aesIn, 0, roundKeys, blockWords, numRounds);
		// beta = 2 only for non-EM AES-192 / AES-256: second block with in[0] XOR 0x01.
		if (beta == 2) {
			byte[] buf = new byte[16];
			JavaSystem.Arraycopy(aesIn, 0, buf, 0, 16);
			buf[0] = (byte)((sbyte)buf[0] ^ 0x01);
			wOff += EmitBlockTrace(w, wOff, buf, 0, roundKeys, blockWords, numRounds);
		}
		if (wOff != ell / 8) {
			throw new System.InvalidOperationException("total witness length mismatch: expected " + (ell / 8) + ", got " + wOff);
		}
		return w;
	}

	/// <summary>
	/// Run one AES encryption block-by-block, interleaving witness writes per
	/// the spec: invnorm-nibble pairs on odd rounds (before SubBytes), raw
	/// state on even rounds (after SubBytes+ShiftRows). Returns bytes written.
	/// </summary>
	private static int EmitBlockTrace(byte[] w, int wOff, byte[] @in, int inOff, byte[] roundKeys, int blockWords, int numRounds) {
		int start = wOff;
		byte[] state = new byte[blockWords * 4];
		JavaSystem.Arraycopy(@in, inOff, state, 0, blockWords * 4);
		FaestAes.AddRoundKey(state, roundKeys, 0, blockWords);
		for (int round = 1; round < numRounds; ++round) {
			if ((round & 1) == 1) {
				wOff += FaestAes.StoreInvnormState(w, wOff, state, blockWords);
			}
			FaestAes.SubBytes(state, blockWords);
			FaestAes.ShiftRow(state, blockWords);
			if ((round & 1) == 0) {
				wOff += FaestAes.StoreState(w, wOff, state, blockWords);
			}
			FaestAes.MixColumn(state, blockWords);
			FaestAes.AddRoundKey(state, roundKeys, round, blockWords);
		}
		return wOff - start;
	}
}
