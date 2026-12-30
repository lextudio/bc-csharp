namespace Org.BouncyCastle.Pqc.Crypto.Picnic;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Bits = Org.BouncyCastle.Math.Raw.Bits;
using IXof = Org.BouncyCastle.Crypto.IXof;
using Integers = Org.BouncyCastle.Utilities.Integers;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;
using ShakeDigest = Org.BouncyCastle.Crypto.Digests.ShakeDigest;

public partial class PicnicEngine {
	private static readonly Logger LOG = Logger.GetLogger((typeof(PicnicEngine)).GetName());

	// same for all parameter sets
	protected internal const int saltSizeBytes = 32;

	private const int MAX_DIGEST_SIZE = 64;

	private const int WORD_SIZE_BITS = 32;

	// the word size for the implementation. Not a LowMC parameter
	private const int LOWMC_MAX_STATE_SIZE = 64;

	protected internal const int LOWMC_MAX_WORDS = (LOWMC_MAX_STATE_SIZE / 4);

	protected const int LOWMC_MAX_KEY_BITS = 256;

	protected const int LOWMC_MAX_AND_GATES = (3 * 38 * 10 + 4);

	/* Rounded to nearest byte */
	private const int MAX_AUX_BYTES = ((LOWMC_MAX_AND_GATES + LOWMC_MAX_KEY_BITS) / 8 + 1);

	/* Maximum lengths in bytes */
	private const int PICNIC_MAX_LOWMC_BLOCK_SIZE = 32;

	//    private static final int PICNIC_MAX_PUBLICKEY_SIZE = (2 * PICNIC_MAX_LOWMC_BLOCK_SIZE + 1);
	/*
	 * < Largest serialized public key size, in bytes
	 */
	//    private static final int PICNIC_MAX_PRIVATEKEY_SIZE = (3 * PICNIC_MAX_LOWMC_BLOCK_SIZE + 2);
	/*
	 * < Largest serialized private key size, in bytes
	 */
	//    private static final int PICNIC_MAX_SIGNATURE_SIZE = 209522;
	/*
	 * < Largest signature size, in bytes
	 */
	private const int TRANSFORM_FS = 0;

	private const int TRANSFORM_UR = 1;

	private const int TRANSFORM_INVALID = 255;

	/// parameters
	private readonly int CRYPTO_SECRETKEYBYTES;

	private readonly int CRYPTO_PUBLICKEYBYTES;

	private readonly int CRYPTO_BYTES;

	// varies between parameter sets
	protected internal readonly int numRounds;

	protected readonly int numSboxes;

	protected internal readonly int stateSizeBits;

	protected internal readonly int stateSizeBytes;

	protected internal readonly int stateSizeWords;

	protected internal readonly int andSizeBytes;

	protected readonly int UnruhGWithoutInputBytes;

	protected internal readonly int UnruhGWithInputBytes;

	protected internal readonly int numMPCRounds;

	// T
	protected internal readonly int numOpenedRounds;

	// u
	protected internal readonly int numMPCParties;

	// N
	protected internal readonly int seedSizeBytes;

	protected internal readonly int digestSizeBytes;

	protected readonly int pqSecurityLevel;

	protected internal readonly IXof digest;

	///
	private readonly int transform;

	private readonly int parameters;

	private int signatureLength;

	public virtual int GetSecretKeySize() {
		return CRYPTO_SECRETKEYBYTES;
	}

	public virtual int GetPublicKeySize() {
		return CRYPTO_PUBLICKEYBYTES;
	}

	public virtual int GetSignatureSize(int messageLength) {
		return CRYPTO_BYTES + messageLength;
	}

	public virtual int GetTrueSignatureSize() {
		return signatureLength;
	}

	protected internal readonly LowmcConstants _lowmcConstants;

	internal PicnicEngine(int picnicParams, LowmcConstants lowmcConstants) {
		this._lowmcConstants = lowmcConstants;
		parameters = picnicParams;
		switch (parameters) {
		case 1:
		case 2:
			/*Picnic_L1_FS
			Picnic_L1_UR*/
			pqSecurityLevel = 64;
			stateSizeBits = 128;
			numMPCRounds = 219;
			numMPCParties = 3;
			numSboxes = 10;
			numRounds = 20;
			digestSizeBytes = 32;
			numOpenedRounds = 0;
			break;
		case 3:
		case 4:
			/* Picnic_L3_FS
			Picnic_L3_UR*/
			pqSecurityLevel = 96;
			stateSizeBits = 192;
			numMPCRounds = 329;
			numMPCParties = 3;
			numSboxes = 10;
			numRounds = 30;
			digestSizeBytes = 48;
			numOpenedRounds = 0;
			break;
		case 5:
		case 6:
			/* Picnic_L5_FS
			Picnic_L5_UR*/
			pqSecurityLevel = 128;
			stateSizeBits = 256;
			numMPCRounds = 438;
			numMPCParties = 3;
			numSboxes = 10;
			numRounds = 38;
			digestSizeBytes = 64;
			numOpenedRounds = 0;
			break;
		case 7:
			/*Picnic3_L1*/
			pqSecurityLevel = 64;
			stateSizeBits = 129;
			numMPCRounds = 250;
			numOpenedRounds = 36;
			numMPCParties = 16;
			numSboxes = 43;
			numRounds = 4;
			digestSizeBytes = 32;
			break;
		case 8:
			/*Picnic3_L3*/
			pqSecurityLevel = 96;
			stateSizeBits = 192;
			numMPCRounds = 419;
			numOpenedRounds = 52;
			numMPCParties = 16;
			numSboxes = 64;
			numRounds = 4;
			digestSizeBytes = 48;
			break;
		case 9:
			/*Picnic3_L5*/
			pqSecurityLevel = 128;
			stateSizeBits = 255;
			numMPCRounds = 601;
			numOpenedRounds = 68;
			numMPCParties = 16;
			numSboxes = 85;
			numRounds = 4;
			digestSizeBytes = 64;
			break;
		case 10:
			/*Picnic_L1_full*/
			pqSecurityLevel = 64;
			stateSizeBits = 129;
			numMPCRounds = 219;
			numMPCParties = 3;
			numSboxes = 43;
			numRounds = 4;
			digestSizeBytes = 32;
			numOpenedRounds = 0;
			break;
		case 11:
			/*Picnic_L3_full*/
			pqSecurityLevel = 96;
			stateSizeBits = 192;
			numMPCRounds = 329;
			numMPCParties = 3;
			numSboxes = 64;
			numRounds = 4;
			digestSizeBytes = 48;
			numOpenedRounds = 0;
			break;
		case 12:
			/*Picnic_L5_full*/
			pqSecurityLevel = 128;
			stateSizeBits = 255;
			numMPCRounds = 438;
			numMPCParties = 3;
			numSboxes = 85;
			numRounds = 4;
			digestSizeBytes = 64;
			numOpenedRounds = 0;
			break;
		default:
			throw new System.ArgumentException("unknown parameter set " + parameters);
		}
		switch (parameters) {
		case 1:
			/*Picnic_L1_FS*/
			CRYPTO_SECRETKEYBYTES = 49;
			CRYPTO_PUBLICKEYBYTES = 33;
			CRYPTO_BYTES = 34036;
			break;
		case 2:
			/* Picnic_L1_UR*/
			CRYPTO_SECRETKEYBYTES = 49;
			CRYPTO_PUBLICKEYBYTES = 33;
			CRYPTO_BYTES = 53965;
			break;
		case 3:
			/*Picnic_L3_FS*/
			CRYPTO_SECRETKEYBYTES = 73;
			CRYPTO_PUBLICKEYBYTES = 49;
			CRYPTO_BYTES = 76784;
			break;
		case 4:
			/*Picnic_L3_UR*/
			CRYPTO_SECRETKEYBYTES = 73;
			CRYPTO_PUBLICKEYBYTES = 49;
			CRYPTO_BYTES = 121857;
			break;
		case 5:
			/*Picnic_L5_FS*/
			CRYPTO_SECRETKEYBYTES = 97;
			CRYPTO_PUBLICKEYBYTES = 65;
			CRYPTO_BYTES = 132876;
			break;
		case 6:
			/*Picnic_L5_UR*/
			CRYPTO_SECRETKEYBYTES = 97;
			CRYPTO_PUBLICKEYBYTES = 65;
			CRYPTO_BYTES = 209526;
			break;
		case 7:
			/*Picnic3_L1*/
			CRYPTO_SECRETKEYBYTES = 52;
			CRYPTO_PUBLICKEYBYTES = 35;
			CRYPTO_BYTES = 14612;
			break;
		case 8:
			/*Picnic3_L3*/
			CRYPTO_SECRETKEYBYTES = 73;
			CRYPTO_PUBLICKEYBYTES = 49;
			CRYPTO_BYTES = 35028;
			break;
		case 9:
			/*Picnic3_L5*/
			CRYPTO_SECRETKEYBYTES = 97;
			CRYPTO_PUBLICKEYBYTES = 65;
			CRYPTO_BYTES = 61028;
			break;
		case 10:
			/*Picnic_L1_full*/
			CRYPTO_SECRETKEYBYTES = 52;
			CRYPTO_PUBLICKEYBYTES = 35;
			CRYPTO_BYTES = 32061;
			break;
		case 11:
			/*Picnic_L3_full*/
			CRYPTO_SECRETKEYBYTES = 73;
			CRYPTO_PUBLICKEYBYTES = 49;
			CRYPTO_BYTES = 71179;
			break;
		case 12:
			/*Picnic_L5_full*/
			CRYPTO_SECRETKEYBYTES = 97;
			CRYPTO_PUBLICKEYBYTES = 65;
			CRYPTO_BYTES = 126286;
			break;
		default:
			CRYPTO_SECRETKEYBYTES = -1;
			CRYPTO_PUBLICKEYBYTES = -1;
			CRYPTO_BYTES = -1;
			break;
		}
		// calculated depending on above parameters
		andSizeBytes = Utils.NumBytes(numSboxes * 3 * numRounds);
		stateSizeBytes = Utils.NumBytes(stateSizeBits);
		seedSizeBytes = Utils.NumBytes(2 * pqSecurityLevel);
		stateSizeWords = (stateSizeBits + WORD_SIZE_BITS - 1) / WORD_SIZE_BITS;
		switch (parameters) {
		case 1:
		case 3:
		case 5:
		case 7:
		case 8:
		case 9:
		case 10:
		case 11:
		case 12:
			transform = TRANSFORM_FS;
			break;
		case 2:
		case 4:
		case 6:
			transform = TRANSFORM_UR;
			break;
		default:
			transform = TRANSFORM_INVALID;
			break;
		}
		if (transform == 1) {
			UnruhGWithoutInputBytes = seedSizeBytes + andSizeBytes;
			UnruhGWithInputBytes = UnruhGWithoutInputBytes + stateSizeBytes;
		}
		else {
			UnruhGWithoutInputBytes = 0;
			UnruhGWithInputBytes = 0;
		}
		if (stateSizeBits == 128 || stateSizeBits == 129) {
			digest = new ShakeDigest(128);
		}
		else {
			digest = new ShakeDigest(256);
		}
	}

	public virtual bool crypto_sign_open(byte[] m, byte[] sm, byte[] pk) {
		int sigLen = Pack.LittleEndianToInt(sm, 0);
		byte[] m_from_sm = Arrays.CopyOfRange(sm, 4, 4 + m.Length);
		int ret = picnic_verify(pk, m_from_sm, sm, unchecked((uint)(sigLen)));
		if (ret == -1) {
			return false;
		}
		JavaSystem.Arraycopy(sm, 4, m, 0, m.Length);
		return true;
	}

	private int picnic_verify(byte[] pk, byte[] message, byte[] signature, uint sigLen) {
		int sigLen_ = unchecked((int)(sigLen));
		int[] ciphertext = new int[stateSizeWords];
		int[] plaintext = new int[stateSizeWords];
		picnic_read_public_key((uint[])(object)(ciphertext), (uint[])(object)(plaintext), pk);
		if (is_picnic3(parameters)) {
			Signature2 sig = new Signature2(this);
			int ret = DeserializeSignature2(sig, signature, unchecked((uint)(sigLen_)), message.Length + 4);
			if (ret != 0) {
				LOG.Fine("Error couldn't deserialize signature (2)!");
				return -1;
			}
			return verify_picnic3(sig, (uint[])(object)(ciphertext), (uint[])(object)(plaintext), message);
		}
		else {
			Signature sig = new Signature(this);
			int ret = DeserializeSignature(sig, signature, unchecked((uint)(sigLen_)), message.Length + 4);
			if (ret != 0) {
				LOG.Fine("Error couldn't deserialize signature!");
				return -1;
			}
			return Verify(sig, (uint[])(object)(ciphertext), (uint[])(object)(plaintext), message);
		}
	}

	private int Verify(Signature sig, uint[] pubKey, uint[] plaintext, byte[] message) {
		int[] pubKey_ = ((int[])(object)pubKey);
		int[] plaintext_ = ((int[])(object)plaintext);
		byte[][][] @as = global::Org.BouncyCastle.Sharpen.Arrays.New<byte>(numMPCRounds, numMPCParties, digestSizeBytes);
		byte[][][] gs = global::Org.BouncyCastle.Sharpen.Arrays.New<byte>(numMPCRounds, 3, UnruhGWithInputBytes);
		int[][][] viewOutputs = global::Org.BouncyCastle.Sharpen.Arrays.New<int>(numMPCRounds, 3, stateSizeBytes);
		Signature.Proof[] proofs = sig.proofs;
		byte[] received_challengebits = sig.challengeBits;
		int status = 0;
		byte[] computed_challengebits = null;
		byte[] tmp = new byte[JavaMath.Max(6 * stateSizeBytes, stateSizeBytes + andSizeBytes)];
		Tape tape = new Tape(this);
		View[] view1s = new View[numMPCRounds];
		View[] view2s = new View[numMPCRounds];
		/* Allocate a slab of memory for the 3rd view's output in each round */
		for (int i = 0; i < numMPCRounds; i++) {
			view1s[i] = new View(this);
			view2s[i] = new View(this);
			if (!VerifyProof(proofs[i], view1s[i], view2s[i], GetChallenge(received_challengebits, i), sig.salt, unchecked((uint)(i)), tmp, (uint[])(object)(plaintext_), tape)) {
				LOG.Fine(("Invalid signature. Did not verify"));
				return -1;
			}
			// create ordered array of commitments with order computed based on the challenge
			// check commitments of the two opened views
			int challenge = GetChallenge(received_challengebits, i);
			commit(proofs[i].seed1, 0, view1s[i], @as[i][challenge]);
			commit(proofs[i].seed2, 0, view2s[i], @as[i][(challenge + 1) % 3]);
			JavaSystem.Arraycopy(proofs[i].view3Commitment, 0, @as[i][(challenge + 2) % 3], 0, digestSizeBytes);
			if (transform == TRANSFORM_UR) {
				G(challenge, proofs[i].seed1, 0, view1s[i], gs[i][challenge]);
				G((challenge + 1) % 3, proofs[i].seed2, 0, view2s[i], gs[i][(challenge + 1) % 3]);
				int view3UnruhLength = (challenge == 0) ? UnruhGWithInputBytes : UnruhGWithoutInputBytes;
				JavaSystem.Arraycopy(proofs[i].view3UnruhG, 0, gs[i][(challenge + 2) % 3], 0, view3UnruhLength);
			}
			viewOutputs[i][challenge] = view1s[i].outputShare;
			viewOutputs[i][(challenge + 1) % 3] = view2s[i].outputShare;
			int[] view3Output = new int[stateSizeWords];
			/* pointer into the slab to the current 3rd view */
			xor_three((uint[])(object)(view3Output), (uint[])(object)(view1s[i].outputShare), (uint[])(object)(view2s[i].outputShare), (uint[])(object)(pubKey_));
			viewOutputs[i][(challenge + 2) % 3] = view3Output;
		}
		computed_challengebits = new byte[Utils.NumBytes(2 * numMPCRounds)];
		H3((uint[])(object)(pubKey_), (uint[])(object)(plaintext_), (uint[][][])(object)(viewOutputs), @as, computed_challengebits, sig.salt, message, gs);
		if (!SubarrayEquals(received_challengebits, computed_challengebits, Utils.NumBytes(2 * numMPCRounds))) {
			LOG.Fine(("Invalid signature. Did not verify"));
			status = -1;
		}
		return status;
	}

	internal virtual bool VerifyProof(Signature.Proof proof, View view1, View view2, int challenge, byte[] salt, uint roundNumber, byte[] tmp, uint[] plaintext, Tape tape) {
		int roundNumber_ = unchecked((int)(roundNumber));
		int[] plaintext_ = ((int[])(object)plaintext);
		JavaSystem.Arraycopy(proof.communicatedBits, 0, view2.communicatedBits, 0, andSizeBytes);
		tape.pos = 0;
		//        System.out.println("tmp: " + Hex.toHexString(tmp));
		bool status = false;
		switch (challenge) {
		case 0:
			// in this case, both views' inputs are derivable from the input share
			status = CreateRandomTape(proof.seed1, 0, salt, unchecked((uint)(roundNumber_)), unchecked((uint)(0)), tmp, stateSizeBytes + andSizeBytes);
			Pack.LittleEndianToInt(tmp, 0, view1.inputShare);
			//todo check
			JavaSystem.Arraycopy(tmp, stateSizeBytes, tape.tapes[0], 0, andSizeBytes);
			status = status && CreateRandomTape(proof.seed2, 0, salt, unchecked((uint)(roundNumber_)), unchecked((uint)(1)), tmp, stateSizeBytes + andSizeBytes);
			if (!status) {
				break;
			}
			Pack.LittleEndianToInt(tmp, 0, view2.inputShare);
			//todo check
			JavaSystem.Arraycopy(tmp, stateSizeBytes, tape.tapes[1], 0, andSizeBytes);
			break;
		case 1:
			// in this case view2's input share was already given to us explicitly as
			// it is not computable from the seed. We just need to compute view1's input from
			// its seed
			status = CreateRandomTape(proof.seed1, 0, salt, unchecked((uint)(roundNumber_)), unchecked((uint)(1)), tmp, stateSizeBytes + andSizeBytes);
			Pack.LittleEndianToInt(tmp, 0, view1.inputShare);
			//todo check
			JavaSystem.Arraycopy(tmp, stateSizeBytes, tape.tapes[0], 0, andSizeBytes);
			status = status && CreateRandomTape(proof.seed2, 0, salt, unchecked((uint)(roundNumber_)), unchecked((uint)(2)), tape.tapes[1], andSizeBytes);
			if (!status) {
				break;
			}
			JavaSystem.Arraycopy(proof.inputShare, 0, view2.inputShare, 0, stateSizeWords);
			break;
		case 2:
			// in this case view1's input share was already given to us explicitly as
			// it is not computable from the seed. We just need to compute view2's input from
			// its seed
			status = CreateRandomTape(proof.seed1, 0, salt, unchecked((uint)(roundNumber_)), unchecked((uint)(2)), tape.tapes[0], andSizeBytes);
			JavaSystem.Arraycopy(proof.inputShare, 0, view1.inputShare, 0, stateSizeWords);
			status = status && CreateRandomTape(proof.seed2, 0, salt, unchecked((uint)(roundNumber_)), unchecked((uint)(0)), tmp, stateSizeBytes + andSizeBytes);
			if (!status) {
				break;
			}
			Pack.LittleEndianToInt(tmp, 0, view2.inputShare);
			//todo check
			JavaSystem.Arraycopy(tmp, stateSizeBytes, tape.tapes[1], 0, andSizeBytes);
			break;
		default:
			LOG.Fine("Invalid Challenge!");
			break;
		}
		if (!status) {
			LOG.Fine("Failed to generate random tapes, signature verification will fail (but signature may actually be valid)");
			return false;
		}
		Utils.ZeroTrailingBits(view1.inputShare, stateSizeBits);
		Utils.ZeroTrailingBits(view2.inputShare, stateSizeBits);
		int[] tmp_ints = Pack.LittleEndianToInt(tmp, 0, tmp.Length / 4);
		mpc_LowMC_verify(view1, view2, tape, (uint[])(object)(tmp_ints), (uint[])(object)(plaintext_), challenge);
		return true;
	}

	internal virtual void mpc_LowMC_verify(View view1, View view2, Tape tapes, uint[] tmp, uint[] plaintext, int challenge) {
		int[] tmp_ = ((int[])(object)tmp);
		int[] plaintext_ = ((int[])(object)plaintext);
		Arrays.Fill(tmp_, 0, tmp_.Length, 0);
		mpc_xor_constant_verify((uint[])(object)(tmp_), (uint[])(object)(plaintext_), 0, stateSizeWords, challenge);
		KMatricesWithPointer current = _lowmcConstants.KMatrix(this, 0);
		matrix_mul_offset((uint[])(object)(tmp_), 0, (uint[])(object)(view1.inputShare), 0, (uint[])(object)(((int[])(object)current.GetData())), current.GetMatrixPointer());
		matrix_mul_offset((uint[])(object)(tmp_), stateSizeWords, (uint[])(object)(view2.inputShare), 0, (uint[])(object)(((int[])(object)current.GetData())), current.GetMatrixPointer());
		mpc_xor((uint[])(object)(tmp_), (uint[])(object)(tmp_), 2);
		for (int r = 1; r <= numRounds; ++r) {
			current = _lowmcConstants.KMatrix(this, r);
			matrix_mul_offset((uint[])(object)(tmp_), 0, (uint[])(object)(view1.inputShare), 0, (uint[])(object)(((int[])(object)current.GetData())), current.GetMatrixPointer());
			matrix_mul_offset((uint[])(object)(tmp_), stateSizeWords, (uint[])(object)(view2.inputShare), 0, (uint[])(object)(((int[])(object)current.GetData())), current.GetMatrixPointer());
			mpc_substitution_verify((uint[])(object)(tmp_), tapes, view1, view2);
			current = _lowmcConstants.LMatrix(this, r - 1);
			mpc_matrix_mul((uint[])(object)(tmp_), 2 * stateSizeWords, (uint[])(object)(tmp_), 2 * stateSizeWords, (uint[])(object)(((int[])(object)current.GetData())), current.GetMatrixPointer(), 2);
			current = _lowmcConstants.RConstant(this, r - 1);
			mpc_xor_constant_verify((uint[])(object)(tmp_), (uint[])(object)(((int[])(object)current.GetData())), current.GetMatrixPointer(), stateSizeWords, challenge);
			mpc_xor((uint[])(object)(tmp_), (uint[])(object)(tmp_), 2);
		}
		JavaSystem.Arraycopy(tmp_, 2 * stateSizeWords, view1.outputShare, 0, stateSizeWords);
		JavaSystem.Arraycopy(tmp_, 3 * stateSizeWords, view2.outputShare, 0, stateSizeWords);
	}

	internal virtual void mpc_substitution_verify(uint[] state, Tape rand, View view1, View view2) {
		int[] state_ = ((int[])(object)state);
		int[] a = new int[2];
		int[] b = new int[2];
		int[] c = new int[2];
		int[] ab = new int[2];
		int[] bc = new int[2];
		int[] ca = new int[2];
		int stateOffset;
		for (int i = 0; i < numSboxes * 3; i += 3) {
			for (int j = 0; j < 2; j++) {
				stateOffset = ((2 + j) * stateSizeWords) * 32;
				a[j] = Utils.GetBitFromWordArray(state_, stateOffset + i + 2);
				b[j] = Utils.GetBitFromWordArray(state_, stateOffset + i + 1);
				c[j] = Utils.GetBitFromWordArray(state_, stateOffset + i);
			}
			mpc_AND_verify((uint[])(object)(a), (uint[])(object)(b), (uint[])(object)(ab), rand, view1, view2);
			mpc_AND_verify((uint[])(object)(b), (uint[])(object)(c), (uint[])(object)(bc), rand, view1, view2);
			mpc_AND_verify((uint[])(object)(c), (uint[])(object)(a), (uint[])(object)(ca), rand, view1, view2);
			for (int j = 0; j < 2; j++) {
				stateOffset = ((2 + j) * stateSizeWords) * 32;
				Utils.SetBitInWordArray(state_, stateOffset + i + 2, a[j] ^ (bc[j]));
				Utils.SetBitInWordArray(state_, stateOffset + i + 1, a[j] ^ b[j] ^ (ca[j]));
				Utils.SetBitInWordArray(state_, stateOffset + i, a[j] ^ b[j] ^ c[j] ^ (ab[j]));
			}
		}
	}

	internal virtual void mpc_AND_verify(uint[] in1, uint[] in2, uint[] @out, Tape rand, View view1, View view2) {
		int[] in1_ = ((int[])(object)in1);
		int[] in2_ = ((int[])(object)in2);
		int[] out_ = ((int[])(object)@out);
		int r0 = (sbyte)Utils.GetBit(rand.tapes[0], rand.pos);
		int r1 = (sbyte)Utils.GetBit(rand.tapes[1], rand.pos);
		int a0 = in1_[0];
		int a1 = in1_[1];
		int b0 = in2_[0];
		int b1 = in2_[1];
		out_[0] = (a0 & b1) ^ (a1 & b0) ^ (a0 & b0) ^ r0 ^ r1;
		Utils.SetBit(view1.communicatedBits, rand.pos, (byte)out_[0]);
		out_[1] = (sbyte)Utils.GetBit(view2.communicatedBits, rand.pos);
		rand.pos++;
	}

	private void mpc_xor_constant_verify(uint[] state, uint[] @in, int inOffset, int length, int challenge) {
		int[] state_ = ((int[])(object)state);
		int[] in_ = ((int[])(object)@in);
		/* During verify, where the first share is stored in state depends on the challenge */
		int offset = 0;
		if (challenge == 0) {
			offset = 2 * stateSizeWords;
		}
		else if (challenge == 2) {
			offset = 3 * stateSizeWords;
		}
		else {
			return;
		}
		for (int i = 0; i < length; i++) {
			state_[i + offset] ^= in_[i + inOffset];
		}
	}

	private int DeserializeSignature(Signature sig, byte[] sigBytes, uint sigBytesLen, int sigBytesOffset) {
		int sigBytesLen_ = unchecked((int)(sigBytesLen));
		Signature.Proof[] proofs = sig.proofs;
		byte[] challengeBits = sig.challengeBits;
		int challengesLength = Utils.NumBytes(2 * numMPCRounds);
		/* Validate input buffer is large enough */
		if (sigBytesLen_ < challengesLength) {
			/* ensure the input has at least the challenge */
			return -1;
		}
		// NOTE: This also validates that there are no challenges > 2
		int numNonZeroChallenges = CountNonZeroChallenges(sigBytes, sigBytesOffset);
		if (numNonZeroChallenges < 0) {
			return -1;
		}
		int inputShareSize = numNonZeroChallenges * stateSizeBytes;
		int bytesRequired = challengesLength + saltSizeBytes + numMPCRounds * (2 * seedSizeBytes + andSizeBytes + digestSizeBytes) + inputShareSize;
		if (transform == TRANSFORM_UR) {
			bytesRequired += UnruhGWithInputBytes * (numMPCRounds - numNonZeroChallenges);
			bytesRequired += UnruhGWithoutInputBytes * numNonZeroChallenges;
		}
		if (sigBytesLen_ != bytesRequired) {
			LOG.Fine("sigBytesLen = " + sigBytesLen_ + ", expected bytesRequired = " + bytesRequired);
			return -1;
		}
		JavaSystem.Arraycopy(sigBytes, sigBytesOffset, challengeBits, 0, challengesLength);
		sigBytesOffset += challengesLength;
		JavaSystem.Arraycopy(sigBytes, sigBytesOffset, sig.salt, 0, saltSizeBytes);
		sigBytesOffset += saltSizeBytes;
		for (int i = 0; i < numMPCRounds; i++) {
			int challenge = GetChallenge(challengeBits, i);
			JavaSystem.Arraycopy(sigBytes, sigBytesOffset, proofs[i].view3Commitment, 0, digestSizeBytes);
			sigBytesOffset += digestSizeBytes;
			if (transform == TRANSFORM_UR) {
				int view3UnruhLength = (challenge == 0) ? UnruhGWithInputBytes : UnruhGWithoutInputBytes;
				JavaSystem.Arraycopy(sigBytes, sigBytesOffset, proofs[i].view3UnruhG, 0, view3UnruhLength);
				sigBytesOffset += view3UnruhLength;
			}
			JavaSystem.Arraycopy(sigBytes, sigBytesOffset, proofs[i].communicatedBits, 0, andSizeBytes);
			sigBytesOffset += andSizeBytes;
			JavaSystem.Arraycopy(sigBytes, sigBytesOffset, proofs[i].seed1, 0, seedSizeBytes);
			sigBytesOffset += seedSizeBytes;
			JavaSystem.Arraycopy(sigBytes, sigBytesOffset, proofs[i].seed2, 0, seedSizeBytes);
			sigBytesOffset += seedSizeBytes;
			if (challenge == 1 || challenge == 2) {
				Pack.LittleEndianToInt(sigBytes, sigBytesOffset, proofs[i].inputShare, 0, stateSizeBytes / 4);
				if (stateSizeBits == 129) {
					proofs[i].inputShare[stateSizeWords - 1] = sigBytes[sigBytesOffset + stateSizeBytes - 1] & 0xff;
				}
				sigBytesOffset += stateSizeBytes;
				if (!ArePaddingBitsZero((uint[])(object)(proofs[i].inputShare), stateSizeBits)) {
					return -1;
				}
			}
		}
		return 0;
	}

	private int CountNonZeroChallenges(byte[] challengeBits, int challengeBitsOffset) {
		/* When the FS transform is used, the input share is included in the proof
		 * only when the challenge is 1 or 2.  When deserializing, to compute the
		 * number of bytes expected, we must check how many challenge values are 1
		 * or 2. We also check that no challenges have the invalid value 3. */
		int count = 0;
		int challenges3 = 0;
		int i = 0;
		while (i + 16 <= numMPCRounds) {
			int challenges = Pack.LittleEndianToInt(challengeBits, challengeBitsOffset + (i >>> 2));
			challenges3 |= challenges & (challenges >>> 1);
			count += Integers.BitCount((challenges ^ (challenges >>> 1)) & 0x55555555);
			i += 16;
		}
		int remainingBits = (numMPCRounds - i) * 2;
		if (remainingBits > 0) {
			int remainingBytes = (remainingBits + 7) / 8;
			int challenges = Pack.LittleEndianToInt_Low(challengeBits, challengeBitsOffset + (i >>> 2), remainingBytes);
			challenges &= Utils.GetTrailingBitsMask(remainingBits);
			challenges3 |= challenges & (challenges >>> 1);
			count += Integers.BitCount((challenges ^ (challenges >>> 1)) & 0x55555555);
		}
		return (challenges3 & 0x55555555) == 0 ? count : -1;
	}

	private void picnic_read_public_key(uint[] ciphertext, uint[] plaintext, byte[] pk) {
		int[] ciphertext_ = ((int[])(object)ciphertext);
		int[] plaintext_ = ((int[])(object)plaintext);
		int ciphertextPos = 1;
		int plaintextPos = 1 + stateSizeBytes;
		int fullWords = stateSizeBytes / 4;
		Pack.LittleEndianToInt(pk, ciphertextPos, ciphertext_, 0, fullWords);
		Pack.LittleEndianToInt(pk, plaintextPos, plaintext_, 0, fullWords);
		if (fullWords < stateSizeWords) {
			int fullWordBytes = fullWords * 4;
			int partialWordBytes = stateSizeBytes - fullWordBytes;
			ciphertext_[fullWords] = Pack.LittleEndianToInt_Low(pk, ciphertextPos + fullWordBytes, partialWordBytes);
			plaintext_[fullWords] = Pack.LittleEndianToInt_Low(pk, plaintextPos + fullWordBytes, partialWordBytes);
		}
	}

	private int verify_picnic3(Signature2 sig, uint[] pubKey, uint[] plaintext, byte[] message) {
		int[] pubKey_ = ((int[])(object)pubKey);
		int[] plaintext_ = ((int[])(object)plaintext);
		byte[][][] C = global::Org.BouncyCastle.Sharpen.Arrays.New<byte>(numMPCRounds, numMPCParties, digestSizeBytes);
		byte[][] Ch = global::Org.BouncyCastle.Sharpen.Arrays.New<byte>(numMPCRounds, digestSizeBytes);
		byte[][] Cv = global::Org.BouncyCastle.Sharpen.Arrays.New<byte>(numMPCRounds, digestSizeBytes);
		Msg[] msgs = new Msg[numMPCRounds];
		Tree treeCv = new Tree(this, unchecked((uint)(numMPCRounds)), digestSizeBytes);
		byte[] challengeHash = new byte[MAX_DIGEST_SIZE];
		Tree[] seeds = new Tree[numMPCRounds];
		Tape[] tapes = new Tape[numMPCRounds];
		Tree iSeedsTree = new Tree(this, unchecked((uint)(numMPCRounds)), seedSizeBytes);
		int ret = iSeedsTree.ReconstructSeeds((uint[])(object)(sig.challengeC), unchecked((uint)(numOpenedRounds)), sig.iSeedInfo, unchecked((uint)(sig.iSeedInfoLen)), sig.salt, unchecked((uint)(0)));
		if (ret != 0) {
			return -1;
		}
		/* Populate seeds with values from the signature */
		for (int t = 0; t < numMPCRounds; t++) {
			if (!Contains((uint[])(object)(sig.challengeC), numOpenedRounds, unchecked((uint)(t)))) {
				/* Expand iSeed[t] to seeds for each parties, using a seed tree */
				seeds[t] = new Tree(this, unchecked((uint)(numMPCParties)), seedSizeBytes);
				seeds[t].GenerateSeeds(iSeedsTree.GetLeaf(unchecked((uint)(t))), sig.salt, unchecked((uint)(t)));
			}
			else {
				/* We don't have the initial seed for the round, but instead a seed
				 * for each unopened party */
				seeds[t] = new Tree(this, unchecked((uint)(numMPCParties)), seedSizeBytes);
				int P_index = IndexOf((uint[])(object)(sig.challengeC), numOpenedRounds, unchecked((uint)(t)));
				int[] hideList = new int[1];
				hideList[0] = sig.challengeP[P_index];
				ret = seeds[t].ReconstructSeeds((uint[])(object)(hideList), unchecked((uint)(1)), sig.proofs[t].seedInfo, unchecked((uint)(sig.proofs[t].seedInfoLen)), sig.salt, unchecked((uint)(t)));
				if (ret != 0) {
					LOG.Fine("Failed to reconstruct seeds for round " + t);
					return -1;
				}
			}
		}
		/* Commit */
		int last = numMPCParties - 1;
		byte[] auxBits = new byte[MAX_AUX_BYTES];
		for (int t = 0; t < numMPCRounds; t++) {
			tapes[t] = new Tape(this);
			/* Compute random tapes for all parties.  One party for each repitition
			 * challengeC will have a bogus seed; but we won't use that party's
			 * random tape. */
			CreateRandomTapes(tapes[t], seeds[t].GetLeaves(), unchecked((uint)(unchecked((int)(seeds[t].GetLeavesOffset())))), sig.salt, unchecked((uint)(t)));
			if (!Contains((uint[])(object)(sig.challengeC), numOpenedRounds, unchecked((uint)(t)))) {
				/* We're given iSeed, have expanded the seeds, compute aux from scratch so we can comnpte Com[t] */
				tapes[t].ComputeAuxTape(null);
				for (int j = 0; j < last; j++) {
					commit(C[t][j], seeds[t].GetLeaf(unchecked((uint)(j))), null, sig.salt, unchecked((uint)(t)), unchecked((uint)(j)));
				}
				GetAuxBits(auxBits, tapes[t]);
				commit(C[t][last], seeds[t].GetLeaf(unchecked((uint)(last))), auxBits, sig.salt, unchecked((uint)(t)), unchecked((uint)(last)));
			}
			else {
				/* We're given all seeds and aux bits, except for the unopened
				 * party, we get their commitment */
				int unopened = sig.challengeP[IndexOf((uint[])(object)(sig.challengeC), numOpenedRounds, unchecked((uint)(t)))];
				for (int j = 0; j < last; j++) {
					if (j != unopened) {
						commit(C[t][j], seeds[t].GetLeaf(unchecked((uint)(j))), null, sig.salt, unchecked((uint)(t)), unchecked((uint)(j)));
					}
				}
				if (last != unopened) {
					commit(C[t][last], seeds[t].GetLeaf(unchecked((uint)(last))), sig.proofs[t].aux, sig.salt, unchecked((uint)(t)), unchecked((uint)(last)));
				}
				JavaSystem.Arraycopy(sig.proofs[t].C, 0, C[t][unopened], 0, digestSizeBytes);
			}
		}
		/* Commit to the commitments */
		for (int t = 0; t < numMPCRounds; t++) {
			commit_h(Ch[t], C[t]);
		}
		/* Commit to the views */
		int[] tmp_shares = new int[stateSizeBits];
		for (int t = 0; t < numMPCRounds; t++) {
			msgs[t] = new Msg(this);
			if (Contains((uint[])(object)(sig.challengeC), numOpenedRounds, unchecked((uint)(t)))) {
				/* 2. When t is in C, we have everything we need to re-compute the view, as an honest signer would.
				 * We simulate the MPC with one fewer party; the unopned party's values are all set to zero. */
				int unopened = sig.challengeP[IndexOf((uint[])(object)(sig.challengeC), numOpenedRounds, unchecked((uint)(t)))];
				//                int tapeLengthBytes = 2 * andSizeBytes;
				if (unopened != last) {
					// sig.proofs[t].aux is only set when P_t != N
					tapes[t].SetAuxBits(sig.proofs[t].aux);
				}
				JavaSystem.Arraycopy(sig.proofs[t].msgs, 0, msgs[t].msgs[unopened], 0, andSizeBytes);
				Arrays.Fill(tapes[t].tapes[unopened], unchecked((byte)(0)));
				msgs[t].unopened = unopened;
				byte[] input_bytes = new byte[stateSizeWords * 4];
				JavaSystem.Arraycopy(sig.proofs[t].input, 0, input_bytes, 0, sig.proofs[t].input.Length);
				int[] temp = new int[stateSizeWords];
				Pack.LittleEndianToInt(input_bytes, 0, temp, 0, stateSizeWords);
				int rv = SimulateOnline((uint[])(object)(temp), tapes[t], (uint[])(object)(tmp_shares), msgs[t], (uint[])(object)(plaintext_), (uint[])(object)(pubKey_));
				if (rv != 0) {
					LOG.Fine("MPC simulation failed for round " + t + ", signature invalid");
					return -1;
				}
				commit_v(Cv[t], sig.proofs[t].input, msgs[t]);
			}
			else {
				Cv[t] = null;
			}
		}
		int missingLeavesSize = numMPCRounds - numOpenedRounds;
		int[] missingLeaves = ((int[])(object)GetMissingLeavesList((uint[])(object)(sig.challengeC)));
		ret = treeCv.AddMerkleNodes((uint[])(object)(missingLeaves), unchecked((uint)(missingLeavesSize)), sig.cvInfo, unchecked((uint)(sig.cvInfoLen)));
		if (ret != 0) {
			return -1;
		}
		ret = treeCv.VerifyMerkleTree(Cv, sig.salt);
		if (ret != 0) {
			return -1;
		}
		/* Compute the challenge hash */
		HCP(challengeHash, (uint[])(object)(null), (uint[])(object)(null), Ch, treeCv.nodes[0], sig.salt, (uint[])(object)(pubKey_), (uint[])(object)(plaintext_), message);
		/* Compare to challenge from signature */
		if (!SubarrayEquals(sig.challengeHash, challengeHash, digestSizeBytes)) {
			LOG.Fine("Challenge does not match, signature invalid");
			return -1;
		}
		return ret;
	}

	private int DeserializeSignature2(Signature2 sig, byte[] sigBytes, uint sigLen, int sigBytesOffset) {
		int sigLen_ = unchecked((int)(sigLen));
		/* Read the challenge and salt */
		int bytesRequired = digestSizeBytes + saltSizeBytes;
		if (sigBytes.Length < bytesRequired) {
			return -1;
		}
		JavaSystem.Arraycopy(sigBytes, sigBytesOffset, sig.challengeHash, 0, digestSizeBytes);
		sigBytesOffset += digestSizeBytes;
		JavaSystem.Arraycopy(sigBytes, sigBytesOffset, sig.salt, 0, saltSizeBytes);
		sigBytesOffset += saltSizeBytes;
		ExpandChallengeHash(sig.challengeHash, (uint[])(object)(sig.challengeC), (uint[])(object)(sig.challengeP));
		/* Add size of iSeeds tree data */
		Tree tree = new Tree(this, unchecked((uint)(numMPCRounds)), seedSizeBytes);
		sig.iSeedInfoLen = unchecked((int)(tree.RevealSeedsSize((uint[])(object)(sig.challengeC), unchecked((uint)(numOpenedRounds)))));
		bytesRequired += sig.iSeedInfoLen;
		//        System.out.printf("iSeedInfoLen: %04x\n", sig.iSeedInfoLen);
		/* Add the size of the Cv Merkle tree data */
		int missingLeavesSize = numMPCRounds - numOpenedRounds;
		int[] missingLeaves = ((int[])(object)GetMissingLeavesList((uint[])(object)(sig.challengeC)));
		tree = new Tree(this, unchecked((uint)(numMPCRounds)), digestSizeBytes);
		sig.cvInfoLen = unchecked((int)(tree.OpenMerkleTreeSize((uint[])(object)(missingLeaves), unchecked((uint)(missingLeavesSize)))));
		bytesRequired += sig.cvInfoLen;
		/* Compute the number of bytes required for the proofs */
		int[] hideList = new int[1];
		tree = new Tree(this, unchecked((uint)(numMPCParties)), seedSizeBytes);
		int seedInfoLen = unchecked((int)(tree.RevealSeedsSize((uint[])(object)(hideList), unchecked((uint)(1)))));
		for (int t = 0; t < numMPCRounds; t++) {
			if (Contains((uint[])(object)(sig.challengeC), numOpenedRounds, unchecked((uint)(t)))) {
				int P_t = sig.challengeP[IndexOf((uint[])(object)(sig.challengeC), numOpenedRounds, unchecked((uint)(t)))];
				if (P_t != (numMPCParties - 1)) {
					bytesRequired += andSizeBytes;
				}
				bytesRequired += seedInfoLen;
				bytesRequired += stateSizeBytes;
				bytesRequired += andSizeBytes;
				bytesRequired += digestSizeBytes;
			}
		}
		/* Fail if the signature does not have the exact number of bytes we expect */
		if (sigLen_ != bytesRequired) {
			LOG.Fine("sigLen = " + sigLen_ + ", expected bytesRequired = " + bytesRequired);
			return -1;
		}
		sig.iSeedInfo = new byte[sig.iSeedInfoLen];
		JavaSystem.Arraycopy(sigBytes, sigBytesOffset, sig.iSeedInfo, 0, sig.iSeedInfoLen);
		sigBytesOffset += sig.iSeedInfoLen;
		//        System.out.println("iSeedInfo: " + Hex.toHexString(sig.iSeedInfo));
		sig.cvInfo = new byte[sig.cvInfoLen];
		JavaSystem.Arraycopy(sigBytes, sigBytesOffset, sig.cvInfo, 0, sig.cvInfoLen);
		sigBytesOffset += sig.cvInfoLen;
		/* Read the proofs */
		for (int t = 0; t < numMPCRounds; t++) {
			if (Contains((uint[])(object)(sig.challengeC), numOpenedRounds, unchecked((uint)(t)))) {
				sig.proofs[t] = new Signature2.Proof2(this);
				sig.proofs[t].seedInfoLen = seedInfoLen;
				sig.proofs[t].seedInfo = new byte[sig.proofs[t].seedInfoLen];
				JavaSystem.Arraycopy(sigBytes, sigBytesOffset, sig.proofs[t].seedInfo, 0, sig.proofs[t].seedInfoLen);
				sigBytesOffset += sig.proofs[t].seedInfoLen;
				int P_t = sig.challengeP[IndexOf((uint[])(object)(sig.challengeC), numOpenedRounds, unchecked((uint)(t)))];
				if (P_t != (numMPCParties - 1)) {
					JavaSystem.Arraycopy(sigBytes, sigBytesOffset, sig.proofs[t].aux, 0, andSizeBytes);
					sigBytesOffset += andSizeBytes;
					if (!ArePaddingBitsZero(sig.proofs[t].aux, 3 * numRounds * numSboxes)) {
						LOG.Fine("failed while deserializing aux bits");
						return -1;
					}
				}
				JavaSystem.Arraycopy(sigBytes, sigBytesOffset, sig.proofs[t].input, 0, stateSizeBytes);
				sigBytesOffset += stateSizeBytes;
				int msgsByteLength = andSizeBytes;
				JavaSystem.Arraycopy(sigBytes, sigBytesOffset, sig.proofs[t].msgs, 0, msgsByteLength);
				sigBytesOffset += msgsByteLength;
				int msgsBitLength = 3 * numRounds * numSboxes;
				if (!ArePaddingBitsZero(sig.proofs[t].msgs, msgsBitLength)) {
					LOG.Fine("failed while deserializing msgs bits");
					return -1;
				}
				JavaSystem.Arraycopy(sigBytes, sigBytesOffset, sig.proofs[t].C, 0, digestSizeBytes);
				sigBytesOffset += digestSizeBytes;
			}
		}
		return 0;
	}

	private bool ArePaddingBitsZero(byte[] data, int bitLength) {
		int byteLength = Utils.NumBytes(bitLength);
		for (int i = bitLength; i < byteLength * 8; i++) {
			int bit_i = (sbyte)Utils.GetBit(data, i);
			if (bit_i != 0) {
				return false;
			}
		}
		return true;
	}

	private bool ArePaddingBitsZero(uint[] data, int bitLength) {
		int[] data_ = ((int[])(object)data);
		int partialWord = bitLength & 31;
		if (partialWord == 0) {
			return true;
		}
		int mask = Utils.GetTrailingBitsMask(bitLength);
		return (data_[bitLength >>> 5] & ~mask) == 0;
	}

	public virtual void crypto_sign(byte[] sm, byte[] m, byte[] sk) {
		bool ret = picnic_sign(sk, m, sm);
		if (!ret) {
			return;
			// throw error?
		}
		JavaSystem.Arraycopy(m, 0, sm, 4, m.Length);
	}

	private bool picnic_sign(byte[] sk, byte[] message, byte[] signature) {
		int[] data = new int[stateSizeWords];
		int[] ciphertext = new int[stateSizeWords];
		int[] plaintext = new int[stateSizeWords];
		int dataPos = 1;
		int ciphertextPos = 1 + stateSizeBytes;
		int plaintextPos = 1 + 2 * stateSizeBytes;
		int fullWords = stateSizeBytes / 4;
		Pack.LittleEndianToInt(sk, dataPos, data, 0, fullWords);
		Pack.LittleEndianToInt(sk, ciphertextPos, ciphertext, 0, fullWords);
		Pack.LittleEndianToInt(sk, plaintextPos, plaintext, 0, fullWords);
		if (fullWords < stateSizeWords) {
			int fullWordBytes = fullWords * 4;
			int partialWordBytes = stateSizeBytes - fullWordBytes;
			data[fullWords] = Pack.LittleEndianToInt_Low(sk, dataPos + fullWordBytes, partialWordBytes);
			ciphertext[fullWords] = Pack.LittleEndianToInt_Low(sk, ciphertextPos + fullWordBytes, partialWordBytes);
			plaintext[fullWords] = Pack.LittleEndianToInt_Low(sk, plaintextPos + fullWordBytes, partialWordBytes);
		}
		if (!is_picnic3(parameters)) {
			Signature sig = new Signature(this);
			int ret = sign_picnic1((uint[])(object)(data), (uint[])(object)(ciphertext), (uint[])(object)(plaintext), message, sig);
			if (ret != 0) {
				LOG.Fine("Failed to create signature");
				return false;
			}
			int len = SerializeSignature(sig, signature, message.Length + 4);
			if (len < 0) {
				LOG.Fine("Failed to serialize signature");
				return false;
			}
			signatureLength = len;
			Pack.IntToLittleEndian(len, signature, 0);
			return true;
		}
		else {
			Signature2 sig = new Signature2(this);
			bool ret = sign_picnic3((uint[])(object)(data), (uint[])(object)(ciphertext), (uint[])(object)(plaintext), message, sig);
			if (!ret) {
				LOG.Fine("Failed to create signature");
				return false;
			}
			int len = SerializeSignature2(sig, signature, message.Length + 4);
			if (len < 0) {
				LOG.Fine("Failed to serialize signature");
				return false;
			}
			signatureLength = len;
			Pack.IntToLittleEndian(len, signature, 0);
			return true;
		}
	}

	/** Serialization functions ***/
	internal virtual int SerializeSignature(Signature sig, byte[] sigBytes, int sigOffset) {
		Signature.Proof[] proofs = sig.proofs;
		byte[] challengeBits = sig.challengeBits;
		/* Validate input buffer is large enough */
		int bytesRequired = Utils.NumBytes(2 * numMPCRounds) + saltSizeBytes + numMPCRounds * (2 * seedSizeBytes + stateSizeBytes + andSizeBytes + digestSizeBytes);
		if (transform == TRANSFORM_UR) {
			bytesRequired += UnruhGWithoutInputBytes * numMPCRounds;
		}
		if (CRYPTO_BYTES < bytesRequired) {
			return -1;
		}
		int sigByteIndex = sigOffset;
		JavaSystem.Arraycopy(challengeBits, 0, sigBytes, sigByteIndex, Utils.NumBytes(2 * numMPCRounds));
		sigByteIndex += Utils.NumBytes(2 * numMPCRounds);
		JavaSystem.Arraycopy(sig.salt, 0, sigBytes, sigByteIndex, saltSizeBytes);
		sigByteIndex += saltSizeBytes;
		for (int i = 0; i < numMPCRounds; i++) {
			int challenge = GetChallenge(challengeBits, i);
			JavaSystem.Arraycopy(proofs[i].view3Commitment, 0, sigBytes, sigByteIndex, digestSizeBytes);
			sigByteIndex += digestSizeBytes;
			if (transform == TRANSFORM_UR) {
				int view3UnruhLength = (challenge == 0) ? UnruhGWithInputBytes : UnruhGWithoutInputBytes;
				JavaSystem.Arraycopy(proofs[i].view3UnruhG, 0, sigBytes, sigByteIndex, view3UnruhLength);
				sigByteIndex += view3UnruhLength;
			}
			JavaSystem.Arraycopy(proofs[i].communicatedBits, 0, sigBytes, sigByteIndex, andSizeBytes);
			sigByteIndex += andSizeBytes;
			JavaSystem.Arraycopy(proofs[i].seed1, 0, sigBytes, sigByteIndex, seedSizeBytes);
			sigByteIndex += seedSizeBytes;
			JavaSystem.Arraycopy(proofs[i].seed2, 0, sigBytes, sigByteIndex, seedSizeBytes);
			sigByteIndex += seedSizeBytes;
			if (challenge == 1 || challenge == 2) {
				Pack.IntToLittleEndian(proofs[i].inputShare, 0, stateSizeWords, sigBytes, sigByteIndex);
				sigByteIndex += stateSizeBytes;
			}
		}
		return sigByteIndex - sigOffset;
	}

	internal virtual int GetChallenge(byte[] challenge, int round) {
		return (sbyte)Utils.GetCrumbAligned(challenge, round);
	}

	private int SerializeSignature2(Signature2 sig, byte[] sigBytes, int sigOffset) {
		/* Compute the number of bytes required for the signature */
		int bytesRequired = digestSizeBytes + saltSizeBytes;
		/* challenge and salt */
		bytesRequired += sig.iSeedInfoLen;
		/* Encode only iSeedInfo, the length will be recomputed by deserialize */
		bytesRequired += sig.cvInfoLen;
		for (int t = 0; t < numMPCRounds; t++) {
			/* proofs */
			if (Contains((uint[])(object)(sig.challengeC), numOpenedRounds, unchecked((uint)(t)))) {
				int P_t = sig.challengeP[IndexOf((uint[])(object)(sig.challengeC), numOpenedRounds, unchecked((uint)(t)))];
				bytesRequired += sig.proofs[t].seedInfoLen;
				if (P_t != (numMPCParties - 1)) {
					bytesRequired += andSizeBytes;
				}
				bytesRequired += stateSizeBytes;
				bytesRequired += andSizeBytes;
				bytesRequired += digestSizeBytes;
			}
		}
		if (sigBytes.Length < bytesRequired) {
			return -1;
		}
		int sigByteIndex = sigOffset;
		JavaSystem.Arraycopy(sig.challengeHash, 0, sigBytes, sigByteIndex, digestSizeBytes);
		sigByteIndex += digestSizeBytes;
		JavaSystem.Arraycopy(sig.salt, 0, sigBytes, sigByteIndex, saltSizeBytes);
		sigByteIndex += saltSizeBytes;
		JavaSystem.Arraycopy(sig.iSeedInfo, 0, sigBytes, sigByteIndex, sig.iSeedInfoLen);
		sigByteIndex += sig.iSeedInfoLen;
		JavaSystem.Arraycopy(sig.cvInfo, 0, sigBytes, sigByteIndex, sig.cvInfoLen);
		sigByteIndex += sig.cvInfoLen;
		/* Write the proofs */
		for (int t = 0; t < numMPCRounds; t++) {
			if (Contains((uint[])(object)(sig.challengeC), numOpenedRounds, unchecked((uint)(t)))) {
				JavaSystem.Arraycopy(sig.proofs[t].seedInfo, 0, sigBytes, sigByteIndex, sig.proofs[t].seedInfoLen);
				sigByteIndex += sig.proofs[t].seedInfoLen;
				int P_t = sig.challengeP[IndexOf((uint[])(object)(sig.challengeC), numOpenedRounds, unchecked((uint)(t)))];
				if (P_t != (numMPCParties - 1)) {
					JavaSystem.Arraycopy(sig.proofs[t].aux, 0, sigBytes, sigByteIndex, andSizeBytes);
					sigByteIndex += andSizeBytes;
				}
				JavaSystem.Arraycopy(sig.proofs[t].input, 0, sigBytes, sigByteIndex, stateSizeBytes);
				sigByteIndex += stateSizeBytes;
				JavaSystem.Arraycopy(sig.proofs[t].msgs, 0, sigBytes, sigByteIndex, andSizeBytes);
				sigByteIndex += andSizeBytes;
				JavaSystem.Arraycopy(sig.proofs[t].C, 0, sigBytes, sigByteIndex, digestSizeBytes);
				sigByteIndex += digestSizeBytes;
			}
		}
		return sigByteIndex - sigOffset;
	}

	private int sign_picnic1(uint[] privateKey, uint[] pubKey, uint[] plaintext, byte[] message, Signature sig) {
		int[] privateKey_ = ((int[])(object)privateKey);
		int[] pubKey_ = ((int[])(object)pubKey);
		int[] plaintext_ = ((int[])(object)plaintext);
		bool status;
		/* Allocate views and commitments for all parallel iterations */
		View[][] views = global::Org.BouncyCastle.Sharpen.Arrays.New<View>(numMPCRounds, 3);
		byte[][][] @as = global::Org.BouncyCastle.Sharpen.Arrays.New<byte>(numMPCRounds, numMPCParties, digestSizeBytes);
		byte[][][] gs = global::Org.BouncyCastle.Sharpen.Arrays.New<byte>(numMPCRounds, 3, UnruhGWithInputBytes);
		/* Compute seeds for all parallel iterations */
		byte[] seeds = ComputeSeeds((uint[])(object)(privateKey_), (uint[])(object)(pubKey_), (uint[])(object)(plaintext_), message);
		int seedLen = numMPCParties * seedSizeBytes;
		JavaSystem.Arraycopy(seeds, (seedLen) * (numMPCRounds), sig.salt, 0, saltSizeBytes);
		//Allocate a random tape (re-used per parallel iteration), and a temporary buffer
		Tape tape = new Tape(this);
		byte[] tmp = new byte[JavaMath.Max(9 * stateSizeBytes, stateSizeBytes + andSizeBytes)];
		for (int k = 0; k < numMPCRounds; k++) {
			views[k][0] = new View(this);
			views[k][1] = new View(this);
			views[k][2] = new View(this);
			// for first two players get all tape INCLUDING INPUT SHARE from seed
			for (int j = 0; j < 2; j++) {
				status = CreateRandomTape(seeds, (seedLen) * k + j * seedSizeBytes, sig.salt, unchecked((uint)(k)), unchecked((uint)(j)), tmp, stateSizeBytes + andSizeBytes);
				if (!status) {
					LOG.Fine("createRandomTape failed");
					return -1;
				}
				int[] inputShare = views[k][j].inputShare;
				Pack.LittleEndianToInt(tmp, 0, inputShare);
				Utils.ZeroTrailingBits(inputShare, stateSizeBits);
				JavaSystem.Arraycopy(tmp, stateSizeBytes, tape.tapes[j], 0, andSizeBytes);
			}
			// Now set third party's wires. The random bits are from the seed, the input is
			// the XOR of other two inputs and the private key
			status = CreateRandomTape(seeds, (seedLen) * k + 2 * seedSizeBytes, sig.salt, unchecked((uint)(k)), unchecked((uint)(2)), tape.tapes[2], andSizeBytes);
			if (!status) {
				LOG.Fine("createRandomTape failed");
				return -1;
			}
			xor_three((uint[])(object)(views[k][2].inputShare), (uint[])(object)(privateKey_), (uint[])(object)(views[k][0].inputShare), (uint[])(object)(views[k][1].inputShare));
			tape.pos = 0;
			int[] tmp_int = Pack.LittleEndianToInt(tmp, 0, tmp.Length / 4);
			mpc_LowMC(tape, views[k], (uint[])(object)(plaintext_), (uint[])(object)(tmp_int));
			Pack.IntToLittleEndian(tmp_int, tmp, 0);
			int[] temp = new int[LOWMC_MAX_WORDS];
			xor_three((uint[])(object)(temp), (uint[])(object)(views[k][0].outputShare), (uint[])(object)(views[k][1].outputShare), (uint[])(object)(views[k][2].outputShare));
			if (!SubarrayEquals((uint[])(object)(temp), (uint[])(object)(pubKey_), stateSizeWords)) {
				LOG.Fine("Simulation failed; output does not match public key (round = " + k + ")");
				return -1;
			}
			//Committing
			commit(seeds, ((seedLen) * k) + 0 * seedSizeBytes, views[k][0], @as[k][0]);
			commit(seeds, ((seedLen) * k) + 1 * seedSizeBytes, views[k][1], @as[k][1]);
			commit(seeds, ((seedLen) * k) + 2 * seedSizeBytes, views[k][2], @as[k][2]);
			if (transform == TRANSFORM_UR) {
				G(0, seeds, ((seedLen) * k) + 0 * seedSizeBytes, views[k][0], gs[k][0]);
				G(1, seeds, ((seedLen) * k) + 1 * seedSizeBytes, views[k][1], gs[k][1]);
				G(2, seeds, ((seedLen) * k) + 2 * seedSizeBytes, views[k][2], gs[k][2]);
			}
		}
		//Generating challenges
		H3((uint[])(object)(pubKey_), (uint[])(object)(plaintext_), views, @as, sig.challengeBits, sig.salt, message, gs);
		//Packing Z
		for (int i = 0; i < numMPCRounds; i++) {
			Signature.Proof proof = sig.proofs[i];
			Prove(proof, GetChallenge(sig.challengeBits, i), seeds, ((seedLen) * i), views[i], @as[i], (transform != TRANSFORM_UR) ? null : gs[i]);
			//todo check if
		}
		return 0;
	}

	/* Caller must allocate the first parameter */
	internal virtual void Prove(Signature.Proof proof, int challenge, byte[] seeds, int seedsOffset, View[] views, byte[][] commitments, byte[][] gs) {
		if (challenge == 0) {
			JavaSystem.Arraycopy(seeds, seedsOffset + 0 * seedSizeBytes, proof.seed1, 0, seedSizeBytes);
			JavaSystem.Arraycopy(seeds, seedsOffset + 1 * seedSizeBytes, proof.seed2, 0, seedSizeBytes);
		}
		else if (challenge == 1) {
			JavaSystem.Arraycopy(seeds, seedsOffset + 1 * seedSizeBytes, proof.seed1, 0, seedSizeBytes);
			JavaSystem.Arraycopy(seeds, seedsOffset + 2 * seedSizeBytes, proof.seed2, 0, seedSizeBytes);
		}
		else if (challenge == 2) {
			JavaSystem.Arraycopy(seeds, seedsOffset + 2 * seedSizeBytes, proof.seed1, 0, seedSizeBytes);
			JavaSystem.Arraycopy(seeds, seedsOffset + 0 * seedSizeBytes, proof.seed2, 0, seedSizeBytes);
		}
		else {
			LOG.Fine("Invalid challenge");
			throw new System.ArgumentException("challenge");
		}
		if (challenge == 1 || challenge == 2) {
			JavaSystem.Arraycopy(views[2].inputShare, 0, proof.inputShare, 0, stateSizeWords);
		}
		JavaSystem.Arraycopy(views[(challenge + 1) % 3].communicatedBits, 0, proof.communicatedBits, 0, andSizeBytes);
		JavaSystem.Arraycopy(commitments[(challenge + 2) % 3], 0, proof.view3Commitment, 0, digestSizeBytes);
		if (transform == TRANSFORM_UR) {
			int view3UnruhLength = (challenge == 0) ? UnruhGWithInputBytes : UnruhGWithoutInputBytes;
			JavaSystem.Arraycopy(gs[(challenge + 2) % 3], 0, proof.view3UnruhG, 0, view3UnruhLength);
		}
	}

	private void H3(uint[] circuitOutput, uint[] plaintext, View[][] views, byte[][][] @as, byte[] challengeBits, byte[] salt, byte[] message, byte[][][] gs) {
		int[] circuitOutput_ = ((int[])(object)circuitOutput);
		int[] plaintext_ = ((int[])(object)plaintext);
		digest.Update(unchecked((byte)(1)));
		byte[] tmp = new byte[stateSizeWords * 4];
		/* Hash the output share from each view */
		for (int i = 0; i < numMPCRounds; i++) {
			for (int j = 0; j < 3; j++) {
				Pack.IntToLittleEndian(views[i][j].outputShare, tmp, 0);
				digest.BlockUpdate(tmp, 0, stateSizeBytes);
			}
		}
		ImplH3((uint[])(object)(circuitOutput_), (uint[])(object)(plaintext_), @as, challengeBits, salt, message, gs);
	}

	private void H3(uint[] circuitOutput, uint[] plaintext, uint[][][] viewOutputs, byte[][][] @as, byte[] challengeBits, byte[] salt, byte[] message, byte[][][] gs) {
		int[] circuitOutput_ = ((int[])(object)circuitOutput);
		int[] plaintext_ = ((int[])(object)plaintext);
		int[][][] viewOutputs_ = ((int[][][])(object)viewOutputs);
		digest.Update(unchecked((byte)(1)));
		byte[] tmp = new byte[stateSizeWords * 4];
		/* Hash the output share from each view */
		for (int i = 0; i < numMPCRounds; i++) {
			for (int j = 0; j < 3; j++) {
				Pack.IntToLittleEndian(viewOutputs_[i][j], tmp, 0);
				digest.BlockUpdate(tmp, 0, stateSizeBytes);
			}
		}
		ImplH3((uint[])(object)(circuitOutput_), (uint[])(object)(plaintext_), @as, challengeBits, salt, message, gs);
	}

	private void ImplH3(uint[] circuitOutput, uint[] plaintext, byte[][][] @as, byte[] challengeBits, byte[] salt, byte[] message, byte[][][] gs) {
		int[] circuitOutput_ = ((int[])(object)circuitOutput);
		int[] plaintext_ = ((int[])(object)plaintext);
		byte[] hash = new byte[digestSizeBytes];
		/* Depending on the number of rounds, we might not set part of the last
		 * byte, make sure it's always zero. */
		challengeBits[Utils.NumBytes(numMPCRounds * 2) - 1] = 0;
		/* Hash all the commitments C */
		for (int i = 0; i < numMPCRounds; i++) {
			for (int j = 0; j < 3; j++) {
				digest.BlockUpdate(@as[i][j], 0, digestSizeBytes);
			}
		}
		/* Hash all the commitments G */
		if (transform == TRANSFORM_UR) {
			for (int i = 0; i < numMPCRounds; i++) {
				for (int j = 0; j < 3; j++) {
					int view3UnruhLength = (j == 2) ? UnruhGWithInputBytes : UnruhGWithoutInputBytes;
					digest.BlockUpdate(gs[i][j], 0, view3UnruhLength);
				}
			}
		}
		/* Hash the public key */
		digest.BlockUpdate(Pack.IntToLittleEndian(circuitOutput_), 0, stateSizeBytes);
		digest.BlockUpdate(Pack.IntToLittleEndian(plaintext_), 0, stateSizeBytes);
		/* Hash the salt & message */
		digest.BlockUpdate(salt, 0, saltSizeBytes);
		digest.BlockUpdate(message, 0, message.Length);
		digest.OutputFinal(hash, 0, digestSizeBytes);
		/* Convert hash to a packed string of values in {0,1,2} */
		int round = 0;
		bool isNotDone = true;
		while (isNotDone) {
			for (int i = 0; i < digestSizeBytes; i++) {
				int one_byte = (sbyte)hash[i];
				/* iterate over each pair of bits in the byte */
				for (int j = 0; j < 8; j += 2) {
					int bitPair = ((one_byte >>> (6 - j)) & 0x03);
					if (bitPair < 3) {
						SetChallenge(challengeBits, round, unchecked((uint)(bitPair)));
						round++;
						if (round == numMPCRounds) {
							isNotDone = false;
							break;
						}
					}
				}
				if (!isNotDone) {
					break;
				}
			}
			if (!isNotDone) {
				break;
			}
			/* We need more bits; hash set hash = H_1(hash) */
			digest.Update(unchecked((byte)(1)));
			digest.BlockUpdate(hash, 0, digestSizeBytes);
			digest.OutputFinal(hash, 0, digestSizeBytes);
		}
	}

	private void SetChallenge(byte[] challenge, int round, uint trit) {
		int trit_ = unchecked((int)(trit));
		/* challenge must have length numBytes(numMPCRounds*2)
		 * 0 <= index < numMPCRounds
		 * trit must be in {0,1,2} */
		Utils.SetBit(challenge, 2 * round, (byte)(trit_ & 1));
		Utils.SetBit(challenge, 2 * round + 1, (byte)((trit_ >>> 1) & 1));
	}

	/* This is the random "permuatation" function G for Unruh's transform */
	private void G(int viewNumber, byte[] seed, int seedOffset, View view, byte[] output) {
		int outputBytes = seedSizeBytes + andSizeBytes;
		/* Hash the seed with H_5, store digest in output */
		digest.Update(unchecked((byte)(5)));
		digest.BlockUpdate(seed, seedOffset, seedSizeBytes);
		digest.OutputFinal(output, 0, digestSizeBytes);
		/* Hash H_5(seed), the view, and the length */
		digest.BlockUpdate(output, 0, digestSizeBytes);
		if (viewNumber == 2) {
			digest.BlockUpdate(Pack.IntToLittleEndian(view.inputShare), 0, stateSizeBytes);
			outputBytes += stateSizeBytes;
		}
		digest.BlockUpdate(view.communicatedBits, 0, andSizeBytes);
		digest.BlockUpdate(Pack.IntToLittleEndian(outputBytes), 0, 2);
		digest.OutputFinal(output, 0, outputBytes);
	}

	private void mpc_LowMC(Tape tapes, View[] views, uint[] plaintext, uint[] slab) {
		int[] plaintext_ = ((int[])(object)plaintext);
		int[] slab_ = ((int[])(object)slab);
		Arrays.Fill(slab_, 0, slab_.Length, 0);
		mpc_xor_constant((uint[])(object)(slab_), 3 * stateSizeWords, (uint[])(object)(plaintext_), 0, stateSizeWords);
		KMatricesWithPointer current = _lowmcConstants.KMatrix(this, 0);
		for (int player = 0; player < 3; player++) {
			matrix_mul_offset((uint[])(object)(slab_), player * stateSizeWords, (uint[])(object)(views[player].inputShare), 0, (uint[])(object)(((int[])(object)current.GetData())), current.GetMatrixPointer());
		}
		mpc_xor((uint[])(object)(slab_), (uint[])(object)(slab_), 3);
		for (int r = 1; r <= numRounds; r++) {
			current = _lowmcConstants.KMatrix(this, r);
			for (int player = 0; player < 3; player++) {
				matrix_mul_offset((uint[])(object)(slab_), player * stateSizeWords, (uint[])(object)(views[player].inputShare), 0, (uint[])(object)(((int[])(object)current.GetData())), current.GetMatrixPointer());
			}
			mpc_substitution((uint[])(object)(slab_), tapes, views);
			current = _lowmcConstants.LMatrix(this, r - 1);
			mpc_matrix_mul((uint[])(object)(slab_), 3 * stateSizeWords, (uint[])(object)(slab_), 3 * stateSizeWords, (uint[])(object)(((int[])(object)current.GetData())), current.GetMatrixPointer(), 3);
			current = _lowmcConstants.RConstant(this, r - 1);
			mpc_xor_constant((uint[])(object)(slab_), 3 * stateSizeWords, (uint[])(object)(((int[])(object)current.GetData())), current.GetMatrixPointer(), stateSizeWords);
			mpc_xor((uint[])(object)(slab_), (uint[])(object)(slab_), 3);
		}
		for (int i = 0; i < 3; i++) {
			JavaSystem.Arraycopy(slab_, (3 + i) * stateSizeWords, views[i].outputShare, 0, stateSizeWords);
		}
	}

	private void commit(byte[] seed, int seedOffset, View view, byte[] hash) {
		/* Hash the seed, store result in `hash` */
		digest.Update(unchecked((byte)(4)));
		digest.BlockUpdate(seed, seedOffset, seedSizeBytes);
		digest.OutputFinal(hash, 0, digestSizeBytes);
		/* Compute H_0(H_4(seed), view) */
		digest.Update(unchecked((byte)(0)));
		digest.BlockUpdate(hash, 0, digestSizeBytes);
		digest.BlockUpdate(Pack.IntToLittleEndian(view.inputShare), 0, stateSizeBytes);
		digest.BlockUpdate(view.communicatedBits, 0, andSizeBytes);
		digest.BlockUpdate(Pack.IntToLittleEndian(view.outputShare), 0, stateSizeBytes);
		digest.OutputFinal(hash, 0, digestSizeBytes);
	}

	private void mpc_substitution(uint[] state, Tape rand, View[] views) {
		int[] state_ = ((int[])(object)state);
		int[] a = new int[3];
		int[] b = new int[3];
		int[] c = new int[3];
		int[] ab = new int[3];
		int[] bc = new int[3];
		int[] ca = new int[3];
		int stateOffset;
		for (int i = 0; i < numSboxes * 3; i += 3) {
			for (int j = 0; j < 3; j++) {
				stateOffset = ((3 + j) * stateSizeWords) * 32;
				a[j] = Utils.GetBitFromWordArray(state_, stateOffset + i + 2);
				b[j] = Utils.GetBitFromWordArray(state_, stateOffset + i + 1);
				c[j] = Utils.GetBitFromWordArray(state_, stateOffset + i);
			}
			mpc_AND((uint[])(object)(a), (uint[])(object)(b), (uint[])(object)(ab), rand, views);
			mpc_AND((uint[])(object)(b), (uint[])(object)(c), (uint[])(object)(bc), rand, views);
			mpc_AND((uint[])(object)(c), (uint[])(object)(a), (uint[])(object)(ca), rand, views);
			for (int j = 0; j < 3; j++) {
				stateOffset = ((3 + j) * stateSizeWords) * 32;
				Utils.SetBitInWordArray(state_, stateOffset + i + 2, a[j] ^ (bc[j]));
				Utils.SetBitInWordArray(state_, stateOffset + i + 1, a[j] ^ b[j] ^ (ca[j]));
				Utils.SetBitInWordArray(state_, stateOffset + i, a[j] ^ b[j] ^ c[j] ^ (ab[j]));
			}
		}
	}

	/** Functions implementing Sign ***/
	private void mpc_AND(uint[] in1, uint[] in2, uint[] @out, Tape rand, View[] views) {
		int[] in1_ = ((int[])(object)in1);
		int[] in2_ = ((int[])(object)in2);
		int[] out_ = ((int[])(object)@out);
		int r0 = (sbyte)Utils.GetBit(rand.tapes[0], rand.pos);
		int r1 = (sbyte)Utils.GetBit(rand.tapes[1], rand.pos);
		int r2 = (sbyte)Utils.GetBit(rand.tapes[2], rand.pos);
		out_[0] = (in1_[0] & in2_[1]) ^ (in1_[1] & in2_[0]) ^ (in1_[0] & in2_[0]) ^ r0 ^ r1;
		out_[1] = (in1_[1] & in2_[2]) ^ (in1_[2] & in2_[1]) ^ (in1_[1] & in2_[1]) ^ r1 ^ r2;
		out_[2] = (in1_[2] & in2_[0]) ^ (in1_[0] & in2_[2]) ^ (in1_[2] & in2_[2]) ^ r2 ^ r0;
		Utils.SetBit(views[0].communicatedBits, rand.pos, (byte)out_[0]);
		Utils.SetBit(views[1].communicatedBits, rand.pos, (byte)out_[1]);
		Utils.SetBit(views[2].communicatedBits, rand.pos, (byte)out_[2]);
		rand.pos++;
	}

	private void mpc_xor(uint[] state, uint[] @in, int players) {
		int[] state_ = ((int[])(object)state);
		int[] in_ = ((int[])(object)@in);
		for (int i = 0, count = stateSizeWords * players; i < count; ++i) {
			state_[players * stateSizeWords + i] ^= in_[i];
		}
	}

	private void mpc_matrix_mul(uint[] output, int outputOffset, uint[] state, int stateOffset, uint[] matrix, int matrixOffset, int players) {
		int[] output_ = ((int[])(object)output);
		int[] state_ = ((int[])(object)state);
		int[] matrix_ = ((int[])(object)matrix);
		for (int player = 0; player < players; player++) {
			matrix_mul_offset((uint[])(object)(output_), outputOffset + player * stateSizeWords, (uint[])(object)(state_), stateOffset + player * stateSizeWords, (uint[])(object)(matrix_), matrixOffset);
		}
	}

	/* Compute the XOR of in with the first state vectors. */
	private void mpc_xor_constant(uint[] state, int stateOffset, uint[] @in, int inOffset, int len) {
		int[] state_ = ((int[])(object)state);
		int[] in_ = ((int[])(object)@in);
		for (int i = 0; i < len; i++) {
			state_[i + stateOffset] ^= in_[i + inOffset];
		}
	}

	private bool CreateRandomTape(byte[] seed, int seedOffset, byte[] salt, uint roundNumber, uint playerNumber, byte[] tape, int tapeLen) {
		int roundNumber_ = unchecked((int)(roundNumber));
		int playerNumber_ = unchecked((int)(playerNumber));
		if (tapeLen < digestSizeBytes) {
			return false;
		}
		/* Hash the seed and a constant, store the result in tape. */
		digest.Update(unchecked((byte)(2)));
		digest.BlockUpdate(seed, seedOffset, seedSizeBytes);
		digest.OutputFinal(tape, 0, digestSizeBytes);
		//        System.out.println("tape: " + Hex.toHexString(tape));
		/* Expand the hashed seed, salt, round and player indices, and output
		 * length to create the tape. */
		digest.BlockUpdate(tape, 0, digestSizeBytes);
		// Hash the hashed seed
		digest.BlockUpdate(salt, 0, saltSizeBytes);
		digest.BlockUpdate(Pack.IntToLittleEndian(roundNumber_), 0, 2);
		digest.BlockUpdate(Pack.IntToLittleEndian(playerNumber_), 0, 2);
		digest.BlockUpdate(Pack.IntToLittleEndian(tapeLen), 0, 2);
		digest.OutputFinal(tape, 0, tapeLen);
		return true;
	}

	private byte[] ComputeSeeds(uint[] privateKey, uint[] publicKey, uint[] plaintext, byte[] message) {
		int[] privateKey_ = ((int[])(object)privateKey);
		int[] publicKey_ = ((int[])(object)publicKey);
		int[] plaintext_ = ((int[])(object)plaintext);
		byte[] allSeeds = new byte[seedSizeBytes * (numMPCParties * numMPCRounds) + saltSizeBytes];
		byte[] temp = new byte[PICNIC_MAX_LOWMC_BLOCK_SIZE];
		UpdateDigest((uint[])(object)(privateKey_), temp);
		digest.BlockUpdate(message, 0, message.Length);
		UpdateDigest((uint[])(object)(publicKey_), temp);
		UpdateDigest((uint[])(object)(plaintext_), temp);
		digest.BlockUpdate(Pack.IntToLittleEndian(stateSizeBits), 0, 2);
		// Derive the N*T seeds + 1 salt
		digest.OutputFinal(allSeeds, 0, seedSizeBytes * (numMPCParties * numMPCRounds) + saltSizeBytes);
		return allSeeds;
	}

	private bool sign_picnic3(uint[] privateKey, uint[] pubKey, uint[] plaintext, byte[] message, Signature2 sig) {
		int[] privateKey_ = ((int[])(object)privateKey);
		int[] pubKey_ = ((int[])(object)pubKey);
		int[] plaintext_ = ((int[])(object)plaintext);
		byte[] saltAndRoot = new byte[saltSizeBytes + seedSizeBytes];
		ComputeSaltAndRootSeed(saltAndRoot, (uint[])(object)(privateKey_), (uint[])(object)(pubKey_), (uint[])(object)(plaintext_), message);
		byte[] root = Arrays.CopyOfRange(saltAndRoot, saltSizeBytes, saltAndRoot.Length);
		sig.salt = Arrays.CopyOfRange(saltAndRoot, 0, saltSizeBytes);
		Tree iSeedsTree = new Tree(this, unchecked((uint)(numMPCRounds)), seedSizeBytes);
		iSeedsTree.GenerateSeeds(root, sig.salt, unchecked((uint)(0)));
		byte[][] iSeeds = iSeedsTree.GetLeaves();
		int iSeedsOffset = unchecked((int)(iSeedsTree.GetLeavesOffset()));
		Tape[] tapes = new Tape[numMPCRounds];
		Tree[] seeds = new Tree[numMPCRounds];
		for (int t = 0; t < numMPCRounds; t++) {
			tapes[t] = new Tape(this);
			seeds[t] = new Tree(this, unchecked((uint)(numMPCParties)), seedSizeBytes);
			seeds[t].GenerateSeeds(iSeeds[t + iSeedsOffset], sig.salt, unchecked((uint)(t)));
			CreateRandomTapes(tapes[t], seeds[t].GetLeaves(), unchecked((uint)(unchecked((int)(seeds[t].GetLeavesOffset())))), sig.salt, unchecked((uint)(t)));
		}
		byte[][] inputs = global::Org.BouncyCastle.Sharpen.Arrays.New<byte>(numMPCRounds, stateSizeWords * 4);
		byte[] auxBits = new byte[MAX_AUX_BYTES];
		for (int t = 0; t < numMPCRounds; t++) {
			tapes[t].ComputeAuxTape(inputs[t]);
		}
		/* Commit to seeds and aux bits */
		byte[][][] C = global::Org.BouncyCastle.Sharpen.Arrays.New<byte>(numMPCRounds, numMPCParties, digestSizeBytes);
		for (int t = 0; t < numMPCRounds; t++) {
			for (int j = 0; j < numMPCParties - 1; j++) {
				commit(C[t][j], seeds[t].GetLeaf(unchecked((uint)(j))), null, sig.salt, unchecked((uint)(t)), unchecked((uint)(j)));
			}
			int last = numMPCParties - 1;
			GetAuxBits(auxBits, tapes[t]);
			commit(C[t][last], seeds[t].GetLeaf(unchecked((uint)(last))), auxBits, sig.salt, unchecked((uint)(t)), unchecked((uint)(last)));
		}
		/* Simulate the online phase of the MPC */
		Msg[] msgs = new Msg[numMPCRounds];
		int[] tmp_shares = new int[stateSizeBits];
		for (int t = 0; t < numMPCRounds; t++) {
			msgs[t] = new Msg(this);
			int[] maskedKey = Pack.LittleEndianToInt(inputs[t], 0, stateSizeWords);
			xor_array((uint[])(object)(maskedKey), (uint[])(object)(maskedKey), (uint[])(object)(privateKey_), 0);
			int rv = SimulateOnline((uint[])(object)(maskedKey), tapes[t], (uint[])(object)(tmp_shares), msgs[t], (uint[])(object)(plaintext_), (uint[])(object)(pubKey_));
			if (rv != 0) {
				LOG.Fine("MPC simulation failed, aborting signature");
				return false;
			}
			Pack.IntToLittleEndian(maskedKey, inputs[t], 0);
		}
		/* Commit to the commitments and views */
		byte[][] Ch = global::Org.BouncyCastle.Sharpen.Arrays.New<byte>(numMPCRounds, digestSizeBytes);
		byte[][] Cv = global::Org.BouncyCastle.Sharpen.Arrays.New<byte>(numMPCRounds, digestSizeBytes);
		for (int t = 0; t < numMPCRounds; t++) {
			commit_h(Ch[t], C[t]);
			commit_v(Cv[t], inputs[t], msgs[t]);
		}
		/* Create a Merkle tree with Cv as the leaves */
		Tree treeCv = new Tree(this, unchecked((uint)(numMPCRounds)), digestSizeBytes);
		treeCv.BuildMerkleTree(Cv, sig.salt);
		/* Compute the challenge; two lists of integers */
		sig.challengeC = new int[numOpenedRounds];
		sig.challengeP = new int[numOpenedRounds];
		sig.challengeHash = new byte[digestSizeBytes];
		HCP(sig.challengeHash, (uint[])(object)(sig.challengeC), (uint[])(object)(sig.challengeP), Ch, treeCv.nodes[0], sig.salt, (uint[])(object)(pubKey_), (uint[])(object)(plaintext_), message);
		/* Send information required for checking commitments with Merkle tree.
		 * The commitments the verifier will be missing are those not in challengeC. */
		int missingLeavesSize = numMPCRounds - numOpenedRounds;
		int[] missingLeaves = ((int[])(object)GetMissingLeavesList((uint[])(object)(sig.challengeC)));
		int[] cvInfoLen = new int[1];
		sig.cvInfo = treeCv.OpenMerkleTree((uint[])(object)(missingLeaves), unchecked((uint)(missingLeavesSize)), cvInfoLen);
		sig.cvInfoLen = cvInfoLen[0];
		/* Reveal iSeeds for unopned rounds, those in {0..T-1} \ ChallengeC. */
		sig.iSeedInfo = new byte[numMPCRounds * seedSizeBytes];
		sig.iSeedInfoLen = iSeedsTree.RevealSeeds((uint[])(object)(sig.challengeC), unchecked((uint)(numOpenedRounds)), sig.iSeedInfo, numMPCRounds * seedSizeBytes);
		/* Assemble the proof */
		sig.proofs = new Signature2.Proof2[numMPCRounds];
		for (int t = 0; t < numMPCRounds; t++) {
			if (Contains((uint[])(object)(sig.challengeC), numOpenedRounds, unchecked((uint)(t)))) {
				sig.proofs[t] = new Signature2.Proof2(this);
				int P_index = IndexOf((uint[])(object)(sig.challengeC), numOpenedRounds, unchecked((uint)(t)));
				int[] hideList = new int[1];
				hideList[0] = sig.challengeP[P_index];
				sig.proofs[t].seedInfo = new byte[numMPCParties * seedSizeBytes];
				sig.proofs[t].seedInfoLen = seeds[t].RevealSeeds((uint[])(object)(hideList), unchecked((uint)(1)), sig.proofs[t].seedInfo, numMPCParties * seedSizeBytes);
				int last = numMPCParties - 1;
				if (sig.challengeP[P_index] != last) {
					GetAuxBits(sig.proofs[t].aux, tapes[t]);
				}
				JavaSystem.Arraycopy(inputs[t], 0, sig.proofs[t].input, 0, stateSizeBytes);
				JavaSystem.Arraycopy(msgs[t].msgs[sig.challengeP[P_index]], 0, sig.proofs[t].msgs, 0, andSizeBytes);
				JavaSystem.Arraycopy(C[t][sig.challengeP[P_index]], 0, sig.proofs[t].C, 0, digestSizeBytes);
			}
		}
		return true;
	}

	internal static int IndexOf(uint[] list, int len, uint value) {
		int[] list_ = ((int[])(object)list);
		int value_ = unchecked((int)(value));
		for (int i = 0; i < len; i++) {
			if (list_[i] == value_) {
				return i;
			}
		}
		return -1;
	}

	private uint[] GetMissingLeavesList(uint[] challengeC) {
		int[] challengeC_ = ((int[])(object)challengeC);
		int missingLeavesSize = numMPCRounds - numOpenedRounds;
		int[] missingLeaves = new int[missingLeavesSize];
		int pos = 0;
		for (int i = 0; i < numMPCRounds; i++) {
			if (!Contains((uint[])(object)(challengeC_), numOpenedRounds, unchecked((uint)(i)))) {
				missingLeaves[pos] = i;
				pos++;
			}
		}
		return (uint[])(object)(missingLeaves);
	}

	private void HCP(byte[] challengeHash, uint[] challengeC, uint[] challengeP, byte[][] Ch, byte[] hCv, byte[] salt, uint[] pubKey, uint[] plaintext, byte[] message) {
		int[] challengeC_ = ((int[])(object)challengeC);
		int[] challengeP_ = ((int[])(object)challengeP);
		int[] pubKey_ = ((int[])(object)pubKey);
		int[] plaintext_ = ((int[])(object)plaintext);
		//        assert(numOpenedRounds < numMPCRounds);
		for (int t = 0; t < numMPCRounds; t++) {
			digest.BlockUpdate(Ch[t], 0, digestSizeBytes);
		}
		byte[] temp = new byte[PICNIC_MAX_LOWMC_BLOCK_SIZE];
		digest.BlockUpdate(hCv, 0, digestSizeBytes);
		digest.BlockUpdate(salt, 0, saltSizeBytes);
		UpdateDigest((uint[])(object)(pubKey_), temp);
		UpdateDigest((uint[])(object)(plaintext_), temp);
		digest.BlockUpdate(message, 0, message.Length);
		digest.OutputFinal(challengeHash, 0, digestSizeBytes);
		if ((challengeC_ != null) && (challengeP_ != null)) {
			ExpandChallengeHash(challengeHash, (uint[])(object)(challengeC_), (uint[])(object)(challengeP_));
		}
	}

	internal static int BitsToChunks(int chunkLenBits, byte[] input, int inputLen, uint[] chunks) {
		int[] chunks_ = ((int[])(object)chunks);
		if (chunkLenBits > inputLen * 8) {
			return 0;
		}
		int chunkCount = (inputLen * 8) / chunkLenBits;
		for (int i = 0; i < chunkCount; i++) {
			chunks_[i] = 0;
			for (int j = 0; j < chunkLenBits; j++) {
				chunks_[i] += (sbyte)Utils.GetBit(input, i * chunkLenBits + j) << j;
				//                assert(chunks[i] < (1 << chunkLenBits));
			}
		}
		return chunkCount;
	}

	internal static uint AppendUnique(uint[] list, uint value, uint position) {
		int[] list_ = ((int[])(object)list);
		int value_ = unchecked((int)(value));
		int position_ = unchecked((int)(position));
		if (position_ == 0) {
			list_[position_] = value_;
			return unchecked((uint)(position_ + 1));
		}
		for (int i = 0; i < position_; i++) {
			if (list_[i] == value_) {
				return unchecked((uint)(position_));
			}
		}
		list_[position_] = value_;
		return unchecked((uint)(position_ + 1));
	}

	private void ExpandChallengeHash(byte[] challengeHash, uint[] challengeC, uint[] challengeP) {
		int[] challengeC_ = ((int[])(object)challengeC);
		int[] challengeP_ = ((int[])(object)challengeP);
		// Populate C
		int bitsPerChunkC = Utils.Ceil_log2(numMPCRounds);
		int bitsPerChunkP = Utils.Ceil_log2(numMPCParties);
		int[] chunks = new int[digestSizeBytes * 8 / JavaMath.Min(bitsPerChunkC, bitsPerChunkP)];
		byte[] h = new byte[MAX_DIGEST_SIZE];
		JavaSystem.Arraycopy(challengeHash, 0, h, 0, digestSizeBytes);
		int countC = 0;
		while (countC < numOpenedRounds) {
			int numChunks = BitsToChunks(bitsPerChunkC, h, digestSizeBytes, (uint[])(object)(chunks));
			for (int i = 0; i < numChunks; i++) {
				if (chunks[i] < numMPCRounds) {
					countC = unchecked((int)(AppendUnique((uint[])(object)(challengeC_), unchecked((uint)(chunks[i])), unchecked((uint)(countC)))));
				}
				if (countC == numOpenedRounds) {
					break;
				}
			}
			digest.Update(unchecked((byte)(1)));
			digest.BlockUpdate(h, 0, digestSizeBytes);
			digest.OutputFinal(h, 0, digestSizeBytes);
		}
		// Note that we always compute h = H(h) after setting C
		int countP = 0;
		while (countP < numOpenedRounds) {
			int numChunks = BitsToChunks(bitsPerChunkP, h, digestSizeBytes, (uint[])(object)(chunks));
			for (int i = 0; i < numChunks; i++) {
				if (chunks[i] < numMPCParties) {
					challengeP_[countP] = chunks[i];
					countP++;
				}
				if (countP == numOpenedRounds) {
					break;
				}
			}
			digest.Update(unchecked((byte)(1)));
			digest.BlockUpdate(h, 0, digestSizeBytes);
			digest.OutputFinal(h, 0, digestSizeBytes);
		}
	}

	private void commit_h(byte[] digest_arr, byte[][] C) {
		for (int i = 0; i < numMPCParties; i++) {
			digest.BlockUpdate(C[i], 0, digestSizeBytes);
		}
		digest.OutputFinal(digest_arr, 0, digestSizeBytes);
	}

	private void commit_v(byte[] digest_arr, byte[] input, Msg msg) {
		digest.BlockUpdate(input, 0, stateSizeBytes);
		for (int i = 0; i < numMPCParties; i++) {
			int msgs_size = Utils.NumBytes(msg.pos);
			digest.BlockUpdate(msg.msgs[i], 0, msgs_size);
		}
		digest.OutputFinal(digest_arr, 0, digestSizeBytes);
	}

	private int SimulateOnline(uint[] maskedKey, Tape tape, uint[] tmp_shares, Msg msg, uint[] plaintext, uint[] pubKey) {
		int[] maskedKey_ = ((int[])(object)maskedKey);
		int[] tmp_shares_ = ((int[])(object)tmp_shares);
		int[] plaintext_ = ((int[])(object)plaintext);
		int[] pubKey_ = ((int[])(object)pubKey);
		int ret = 0;
		int[] roundKey = new int[LOWMC_MAX_WORDS];
		int[] state = new int[LOWMC_MAX_WORDS];
		KMatricesWithPointer current = _lowmcConstants.KMatrix(this, 0);
		matrix_mul((uint[])(object)(roundKey), (uint[])(object)(maskedKey_), (uint[])(object)(((int[])(object)current.GetData())), current.GetMatrixPointer());
		// roundKey = maskedKey * KMatrix[0]
		xor_array((uint[])(object)(state), (uint[])(object)(roundKey), (uint[])(object)(plaintext_), 0);
		// state = plaintext + roundKey
		for (int r = 1; r <= numRounds; r++) {
			TapesToWords((uint[])(object)(tmp_shares_), tape);
			mpc_sbox((uint[])(object)(state), (uint[])(object)(tmp_shares_), tape, msg);
			current = _lowmcConstants.LMatrix(this, r - 1);
			matrix_mul((uint[])(object)(state), (uint[])(object)(state), (uint[])(object)(((int[])(object)current.GetData())), current.GetMatrixPointer());
			// state = state * LMatrix (r-1)
			current = _lowmcConstants.RConstant(this, r - 1);
			xor_array((uint[])(object)(state), (uint[])(object)(state), (uint[])(object)(((int[])(object)current.GetData())), current.GetMatrixPointer());
			// state += RConstant
			current = _lowmcConstants.KMatrix(this, r);
			matrix_mul((uint[])(object)(roundKey), (uint[])(object)(maskedKey_), (uint[])(object)(((int[])(object)current.GetData())), current.GetMatrixPointer());
			xor_array((uint[])(object)(state), (uint[])(object)(roundKey), (uint[])(object)(state), 0);
			// state += roundKey
		}
		if (!(SubarrayEquals((uint[])(object)(state), (uint[])(object)(pubKey_), stateSizeWords))) {
			ret = -1;
		}
		return ret;
	}

	private void CreateRandomTapes(Tape tape, byte[][] seeds, uint seedsOffset, byte[] salt, uint t) {
		int seedsOffset_ = unchecked((int)(seedsOffset));
		int t_ = unchecked((int)(t));
		int tapeSizeBytes = 2 * andSizeBytes;
		for (int i = 0; i < numMPCParties; i++) {
			digest.BlockUpdate(seeds[i + seedsOffset_], 0, seedSizeBytes);
			digest.BlockUpdate(salt, 0, saltSizeBytes);
			digest.BlockUpdate(Pack.IntToLittleEndian(t_), 0, 2);
			digest.BlockUpdate(Pack.IntToLittleEndian(i), 0, 2);
			digest.OutputFinal(tape.tapes[i], 0, tapeSizeBytes);
		}
	}

	private static bool SubarrayEquals(byte[] a, byte[] b, int length) {
		if (a.Length < length || b.Length < length) {
			return false;
		}
		for (int i = 0; i < length; i++) {
			if (a[i] != b[i]) {
				return false;
			}
		}
		return true;
	}

	private static bool SubarrayEquals(uint[] a, uint[] b, int length) {
		int[] a_ = ((int[])(object)a);
		int[] b_ = ((int[])(object)b);
		if (a_.Length < length || b_.Length < length) {
			return false;
		}
		for (int i = 0; i < length; i++) {
			if (a_[i] != b_[i]) {
				return false;
			}
		}
		return true;
	}

	internal static uint Extend(uint bit) {
		int bit_ = unchecked((int)(bit));
		return unchecked((uint)(~(bit_ - 1)));
	}

	private void WordToMsgs(uint w, Msg msg) {
		int w_ = unchecked((int)(w));
		for (int i = 0; i < numMPCParties; i++) {
			int w_i = Utils.GetBit(w_, i);
			Utils.SetBit(msg.msgs[i], msg.pos, (byte)w_i);
		}
		msg.pos++;
	}

	private uint mpc_AND(uint a, uint b, uint mask_a, uint mask_b, Tape tape, Msg msg) {
		int a_ = unchecked((int)(a));
		int b_ = unchecked((int)(b));
		int mask_a_ = unchecked((int)(mask_a));
		int mask_b_ = unchecked((int)(mask_b));
		int and_helper = unchecked((int)(tape.TapesToWord()));
		// The special mask value setup during preprocessing for each AND gate
		int s_shares = (unchecked((int)(Extend(unchecked((uint)(a_))))) & mask_b_) ^ (unchecked((int)(Extend(unchecked((uint)(b_))))) & mask_a_) ^ and_helper;
		if (msg.unopened >= 0) {
			int unopenedPartyBit = (sbyte)Utils.GetBit(msg.msgs[msg.unopened], msg.pos);
			s_shares = Utils.SetBit(s_shares, msg.unopened, unopenedPartyBit);
		}
		// Broadcast each share of s
		WordToMsgs(unchecked((uint)(s_shares)), msg);
		return unchecked((uint)(Utils.Parity16(s_shares) ^ (a_ & b_)));
	}

	private void mpc_sbox(uint[] state, uint[] state_masks, Tape tape, Msg msg) {
		int[] state_ = ((int[])(object)state);
		int[] state_masks_ = ((int[])(object)state_masks);
		for (int i = 0; i < numSboxes * 3; i += 3) {
			int a = Utils.GetBitFromWordArray(state_, i + 2);
			int mask_a = state_masks_[i + 2];
			int b = Utils.GetBitFromWordArray(state_, i + 1);
			int mask_b = state_masks_[i + 1];
			int c = Utils.GetBitFromWordArray(state_, i);
			int mask_c = state_masks_[i];
			int ab = unchecked((int)(mpc_AND(unchecked((uint)(a)), unchecked((uint)(b)), unchecked((uint)(mask_a)), unchecked((uint)(mask_b)), tape, msg)));
			int bc = unchecked((int)(mpc_AND(unchecked((uint)(b)), unchecked((uint)(c)), unchecked((uint)(mask_b)), unchecked((uint)(mask_c)), tape, msg)));
			int ca = unchecked((int)(mpc_AND(unchecked((uint)(c)), unchecked((uint)(a)), unchecked((uint)(mask_c)), unchecked((uint)(mask_a)), tape, msg)));
			int d = a ^ bc;
			int e = a ^ b ^ ca;
			int f = a ^ b ^ c ^ ab;
			Utils.SetBitInWordArray(state_, i + 2, d);
			Utils.SetBitInWordArray(state_, i + 1, e);
			Utils.SetBitInWordArray(state_, i, f);
		}
	}

	protected internal virtual void aux_mpc_sbox(uint[] @in, uint[] @out, Tape tape) {
		int[] in_ = ((int[])(object)@in);
		int[] out_ = ((int[])(object)@out);
		for (int i = 0; i < numSboxes * 3; i += 3) {
			int a = Utils.GetBitFromWordArray(in_, i + 2);
			int b = Utils.GetBitFromWordArray(in_, i + 1);
			int c = Utils.GetBitFromWordArray(in_, i);
			int d = Utils.GetBitFromWordArray(out_, i + 2);
			int e = Utils.GetBitFromWordArray(out_, i + 1);
			int f = Utils.GetBitFromWordArray(out_, i);
			int fresh_output_mask_ab = f ^ a ^ b ^ c;
			int fresh_output_mask_bc = d ^ a;
			int fresh_output_mask_ca = e ^ a ^ b;
			aux_mpc_AND(unchecked((uint)(a)), unchecked((uint)(b)), unchecked((uint)(fresh_output_mask_ab)), tape);
			aux_mpc_AND(unchecked((uint)(b)), unchecked((uint)(c)), unchecked((uint)(fresh_output_mask_bc)), tape);
			aux_mpc_AND(unchecked((uint)(c)), unchecked((uint)(a)), unchecked((uint)(fresh_output_mask_ca)), tape);
		}
	}

	private void aux_mpc_AND(uint mask_a, uint mask_b, uint fresh_output_mask, Tape tape) {
		int mask_a_ = unchecked((int)(mask_a));
		int mask_b_ = unchecked((int)(mask_b));
		int fresh_output_mask_ = unchecked((int)(fresh_output_mask));
		int lastParty = numMPCParties - 1;
		int and_helper = unchecked((int)(tape.TapesToWord()));
		and_helper = Utils.Parity16(and_helper) ^ (sbyte)Utils.GetBit(tape.tapes[lastParty], tape.pos - 1);
		int aux_bit = (mask_a_ & mask_b_) ^ and_helper ^ fresh_output_mask_;
		Utils.SetBit(tape.tapes[lastParty], tape.pos - 1, (byte)(aux_bit & 0xff));
	}

	private bool Contains(uint[] list, int len, uint value) {
		int[] list_ = ((int[])(object)list);
		int value_ = unchecked((int)(value));
		for (int i = 0; i < len; i++) {
			if (list_[i] == value_) {
				return true;
			}
		}
		return false;
	}

	private void TapesToWords(uint[] shares, Tape tape) {
		int[] shares_ = ((int[])(object)shares);
		for (int w = 0; w < stateSizeBits; w++) {
			shares_[w] = unchecked((int)(tape.TapesToWord()));
		}
	}

	private void GetAuxBits(byte[] output, Tape tape) {
		byte[] lastTape = tape.tapes[numMPCParties - 1];
		int n = stateSizeBits;
		int pos = 0;
		int tapePos = 0;
		for (int j = 0; j < numRounds; j++) {
			tapePos += n;
			for (int i = 0; i < n; i++) {
				Utils.SetBit(output, pos++, Utils.GetBit(lastTape, tapePos++));
			}
		}
	}

	private void commit(byte[] digest_arr, byte[] seed, byte[] aux, byte[] salt, uint t, uint j) {
		int t_ = unchecked((int)(t));
		int j_ = unchecked((int)(j));
		/* Compute C[t][j];  as digest = H(seed||[aux]) aux is optional */
		digest.BlockUpdate(seed, 0, seedSizeBytes);
		if (aux != null) {
			digest.BlockUpdate(aux, 0, andSizeBytes);
		}
		digest.BlockUpdate(salt, 0, saltSizeBytes);
		digest.BlockUpdate(Pack.IntToLittleEndian(t_), 0, 2);
		digest.BlockUpdate(Pack.IntToLittleEndian(j_), 0, 2);
		digest.OutputFinal(digest_arr, 0, digestSizeBytes);
	}

	private void ComputeSaltAndRootSeed(byte[] saltAndRoot, uint[] privateKey, uint[] pubKey, uint[] plaintext, byte[] message) {
		int[] privateKey_ = ((int[])(object)privateKey);
		int[] pubKey_ = ((int[])(object)pubKey);
		int[] plaintext_ = ((int[])(object)plaintext);
		byte[] temp = new byte[PICNIC_MAX_LOWMC_BLOCK_SIZE];
		// init done in constructor
		UpdateDigest((uint[])(object)(privateKey_), temp);
		digest.BlockUpdate(message, 0, message.Length);
		UpdateDigest((uint[])(object)(pubKey_), temp);
		UpdateDigest((uint[])(object)(plaintext_), temp);
		Pack.ShortToLittleEndian((short)stateSizeBits, temp, 0);
		digest.BlockUpdate(temp, 0, 2);
		digest.OutputFinal(saltAndRoot, 0, saltAndRoot.Length);
	}

	private void UpdateDigest(uint[] block, byte[] temp) {
		int[] block_ = ((int[])(object)block);
		Pack.IntToLittleEndian(block_, temp, 0);
		digest.BlockUpdate(temp, 0, stateSizeBytes);
	}

	internal static bool is_picnic3(int @params) {
		return @params == 7 || @params == 8 || @params == 9;
	}

	//todo return int;
	public virtual void crypto_sign_keypair(byte[] pk, byte[] sk, SecureRandom random) {
		// set array sizes
		byte[] plaintext_bytes = new byte[stateSizeWords * 4];
		byte[] ciphertext_bytes = new byte[stateSizeWords * 4];
		byte[] data_bytes = new byte[stateSizeWords * 4];
		picnic_keygen(plaintext_bytes, ciphertext_bytes, data_bytes, random);
		picnic_write_public_key(ciphertext_bytes, plaintext_bytes, pk);
		picnic_write_private_key(data_bytes, ciphertext_bytes, plaintext_bytes, sk);
	}

	private int picnic_write_private_key(byte[] data, byte[] ciphertext, byte[] plaintext, byte[] buf) {
		int bytesRequired = 1 + 3 * stateSizeBytes;
		if (buf.Length < bytesRequired) {
			LOG.Fine("Failed writing private key!");
			return -1;
		}
		buf[0] = (byte)parameters;
		JavaSystem.Arraycopy(data, 0, buf, 1, stateSizeBytes);
		JavaSystem.Arraycopy(ciphertext, 0, buf, 1 + stateSizeBytes, stateSizeBytes);
		JavaSystem.Arraycopy(plaintext, 0, buf, 1 + 2 * stateSizeBytes, stateSizeBytes);
		return bytesRequired;
	}

	private int picnic_write_public_key(byte[] ciphertext, byte[] plaintext, byte[] buf) {
		int bytesRequired = 1 + 2 * stateSizeBytes;
		if (buf.Length < bytesRequired) {
			LOG.Fine("Failed writing public key!");
			return -1;
		}
		buf[0] = (byte)parameters;
		JavaSystem.Arraycopy(ciphertext, 0, buf, 1, stateSizeBytes);
		JavaSystem.Arraycopy(plaintext, 0, buf, 1 + stateSizeBytes, stateSizeBytes);
		return bytesRequired;
	}

	// todo use object to store pt and ct in public key and data in private key
	private void picnic_keygen(byte[] plaintext_bytes, byte[] ciphertext_bytes, byte[] data_bytes, SecureRandom random) {
		int[] data = new int[data_bytes.Length / 4];
		int[] plaintext = new int[plaintext_bytes.Length / 4];
		int[] ciphertext = new int[ciphertext_bytes.Length / 4];
		// generate a private key
		random.NextBytes(data_bytes);
		Pack.LittleEndianToInt(data_bytes, 0, data);
		Utils.ZeroTrailingBits(data, stateSizeBits);
		// generate a plaintext block
		random.NextBytes(plaintext_bytes);
		Pack.LittleEndianToInt(plaintext_bytes, 0, plaintext);
		Utils.ZeroTrailingBits(plaintext, stateSizeBits);
		// computer ciphertext
		LowMCEnc((uint[])(object)(plaintext), (uint[])(object)(ciphertext), (uint[])(object)(data));
		//copy back to byte array
		Pack.IntToLittleEndian(data, data_bytes, 0);
		Pack.IntToLittleEndian(plaintext, plaintext_bytes, 0);
		Pack.IntToLittleEndian(ciphertext, ciphertext_bytes, 0);
	}

	private void LowMCEnc(uint[] plaintext, uint[] output, uint[] key) {
		int[] plaintext_ = ((int[])(object)plaintext);
		int[] output_ = ((int[])(object)output);
		int[] key_ = ((int[])(object)key);
		int[] roundKey = new int[LOWMC_MAX_WORDS];
		if (plaintext_ != (output_)) {
			/* output will hold the intermediate state */
			JavaSystem.Arraycopy(plaintext_, 0, output_, 0, stateSizeWords);
		}
		KMatricesWithPointer current = _lowmcConstants.KMatrix(this, 0);
		matrix_mul((uint[])(object)(roundKey), (uint[])(object)(key_), (uint[])(object)(((int[])(object)current.GetData())), current.GetMatrixPointer());
		xor_array((uint[])(object)(output_), (uint[])(object)(output_), (uint[])(object)(roundKey), 0);
		for (int r = 1; r <= numRounds; r++) {
			current = _lowmcConstants.KMatrix(this, r);
			matrix_mul((uint[])(object)(roundKey), (uint[])(object)(key_), (uint[])(object)(((int[])(object)current.GetData())), current.GetMatrixPointer());
			Substitution((uint[])(object)(output_));
			current = _lowmcConstants.LMatrix(this, r - 1);
			matrix_mul((uint[])(object)(output_), (uint[])(object)(output_), (uint[])(object)(((int[])(object)current.GetData())), current.GetMatrixPointer());
			current = _lowmcConstants.RConstant(this, r - 1);
			xor_array((uint[])(object)(output_), (uint[])(object)(output_), (uint[])(object)(((int[])(object)current.GetData())), current.GetMatrixPointer());
			xor_array((uint[])(object)(output_), (uint[])(object)(output_), (uint[])(object)(roundKey), 0);
		}
	}

	private void Substitution(uint[] state) {
		int[] state_ = ((int[])(object)state);
		for (int i = 0; i < numSboxes * 3; i += 3) {
			int a = Utils.GetBitFromWordArray(state_, i + 2);
			int b = Utils.GetBitFromWordArray(state_, i + 1);
			int c = Utils.GetBitFromWordArray(state_, i);
			Utils.SetBitInWordArray(state_, i + 2, (a ^ (b & c)));
			Utils.SetBitInWordArray(state_, i + 1, (a ^ b ^ (a & c)));
			Utils.SetBitInWordArray(state_, i, (a ^ b ^ c ^ (a & b)));
		}
	}

	private void xor_three(uint[] output, uint[] in1, uint[] in2, uint[] in3) {
		int[] output_ = ((int[])(object)output);
		int[] in1_ = ((int[])(object)in1);
		int[] in2_ = ((int[])(object)in2);
		int[] in3_ = ((int[])(object)in3);
		for (int i = 0; i < stateSizeWords; i++) {
			output_[i] = in1_[i] ^ in2_[i] ^ in3_[i];
		}
	}

	protected internal virtual void xor_array(uint[] @out, uint[] in1, uint[] in2, int in2_offset) {
		int[] out_ = ((int[])(object)@out);
		int[] in1_ = ((int[])(object)in1);
		int[] in2_ = ((int[])(object)in2);
		for (int i = 0; i < stateSizeWords; i++) {
			out_[i] = in1_[i] ^ in2_[i + in2_offset];
		}
	}

	protected internal virtual void matrix_mul(uint[] output, uint[] state, uint[] matrix, int matrixOffset) {
		int[] output_ = ((int[])(object)output);
		int[] state_ = ((int[])(object)state);
		int[] matrix_ = ((int[])(object)matrix);
		matrix_mul_offset((uint[])(object)(output_), 0, (uint[])(object)(state_), 0, (uint[])(object)(matrix_), matrixOffset);
	}

	protected virtual void matrix_mul_offset(uint[] output, int outputOffset, uint[] state, int stateOffset, uint[] matrix, int matrixOffset) {
		int[] output_ = ((int[])(object)output);
		int[] state_ = ((int[])(object)state);
		int[] matrix_ = ((int[])(object)matrix);
		// Use temp to correctly handle the case when state = output
		int prod;
		int[] temp = new int[LOWMC_MAX_WORDS];
		temp[stateSizeWords - 1] = 0;
		int wholeWords = stateSizeBits / WORD_SIZE_BITS;
		int unusedStateBits = stateSizeWords * WORD_SIZE_BITS - stateSizeBits;
		// The final word mask, with bits reversed within each byte
		int partialWordMask = -1 >>> unusedStateBits;
		partialWordMask = unchecked((int)(Bits.BitPermuteStepSimple(unchecked((uint)(partialWordMask)), unchecked((uint)(0x55555555)), 1)));
		partialWordMask = unchecked((int)(Bits.BitPermuteStepSimple(unchecked((uint)(partialWordMask)), unchecked((uint)(0x33333333)), 2)));
		partialWordMask = unchecked((int)(Bits.BitPermuteStepSimple(unchecked((uint)(partialWordMask)), unchecked((uint)(0x0F0F0F0F)), 4)));
		for (int i = 0; i < stateSizeBits; i++) {
			prod = 0;
			for (int j = 0; j < wholeWords; j++) {
				int index = i * stateSizeWords + j;
				prod ^= state_[stateOffset + j] & matrix_[matrixOffset + index];
			}
			if (unusedStateBits > 0) {
				int index = i * stateSizeWords + wholeWords;
				prod ^= state_[stateOffset + wholeWords] & matrix_[matrixOffset + index] & partialWordMask;
			}
			Utils.SetBit(temp, i, Utils.Parity32(prod));
		}
		JavaSystem.Arraycopy(temp, 0, output_, outputOffset, stateSizeWords);
	}
}
