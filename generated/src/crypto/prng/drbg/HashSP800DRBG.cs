namespace Org.BouncyCastle.Crypto.Prng.Drbg;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using IDigest = Org.BouncyCastle.Crypto.IDigest;
using IEntropySource = Org.BouncyCastle.Crypto.IEntropySource;
using Integers = Org.BouncyCastle.Utilities.Integers;

/// <summary>A SP800-90A Hash DRBG.</summary>
public partial class HashSP800Drbg : ISP80090Drbg {
	private static readonly byte[] ONE;

	private const long RESEED_MAX = 1L << (48 - 1);

	private const int MAX_BITS_REQUEST = 1 << (19 - 1);

	private static readonly Hashtable<object, object> seedlens;

	private IDigest _digest;

	private byte[] _V;

	private byte[] _C;

	private long _reseedCounter;

	private IEntropySource _entropySource;

	private int _securityStrength;

	private int _seedLength;

	/// <summary>Construct a SP800-90A Hash DRBG.</summary>
	/// <param name="digest">source digest to use for DRB stream.</param>
	/// <param name="securityStrength">security strength required (in bits)</param>
	/// <param name="entropySource">source of entropy to use for seeding/reseeding.</param>
	/// <param name="personalizationString">personalization string to distinguish this DRBG (may be null).</param>
	/// <param name="nonce">
	/// nonce to further distinguish this DRBG. SP 800-90A Rev. 1 sec. 8.6.7 requires either a
	/// value with at least (securityStrength / 2) bits of entropy, or a value expected to repeat no more often
	/// than a (securityStrength / 2)-bit random string would. The nonce may be null if the entropy source
	/// supplies the nonce's entropy along with the entropy input, that is, at least (3 * securityStrength / 2)
	/// bits on each request (SP 800-90A Rev. 1 sec. 8.6.7 and 9.1). A null nonce with an entropy source
	/// supplying less is still accepted, but the DRBG is then not compliant; this is not checked.
	/// </param>
	/// <remarks>Minimum entropy requirement is the security strength requested.</remarks>
	public HashSP800Drbg(IDigest digest, int securityStrength, IEntropySource entropySource, byte[] personalizationString, byte[] nonce) {
		if (securityStrength > Utils.GetMaxSecurityStrength(digest)) {
			throw new System.ArgumentException("Requested security strength is not supported by the derivation function");
		}
		if (entropySource.EntropySize < securityStrength) {
			throw new System.ArgumentException("Not enough entropy for security strength required");
		}
		_digest = digest;
		_entropySource = entropySource;
		_securityStrength = securityStrength;
		_seedLength = ((int?)seedlens.Get(digest.AlgorithmName)).IntValue();
		// 1. seed_material = entropy_input || nonce || personalization_string.
		// 2. seed = Hash_df (seed_material, seedlen).
		// 3. V = seed.
		// 4. C = Hash_df ((0x00 || V), seedlen). Comment: Preceed V with a byte
		// of zeros.
		// 5. reseed_counter = 1.
		// 6. Return V, C, and reseed_counter as the initial_working_state
		byte[] entropy = GetEntropy();
		byte[] seedMaterial = Arrays.Concatenate(entropy, nonce, personalizationString);
		byte[] seed = Utils.Hash_df(_digest, seedMaterial, _seedLength);
		_V = seed;
		byte[] subV = new byte[_V.Length + 1];
		JavaSystem.Arraycopy(_V, 0, subV, 1, _V.Length);
		_C = Utils.Hash_df(_digest, subV, _seedLength);
		_reseedCounter = 1;
	}

	/// <summary>Return the block size (in bits) of the DRBG.</summary>
	/// <returns>the number of bits produced on each internal round of the DRBG.</returns>
	public virtual int BlockSize {
		get {
			return _digest.GetDigestSize() * 8;
		}
	}

	/// <summary>Populate a passed in array with random data.</summary>
	/// <param name="output">output array for generated bits.</param>
	/// <param name="additionalInput">additional input to be added to the DRBG in this step.</param>
	/// <param name="predictionResistant">true if a reseed should be forced, false otherwise.</param>
	/// <returns>number of bits generated, -1 if a reseed required.</returns>
	public virtual int Generate(byte[] output, int outputOff, int outputLen, byte[] additionalInput, bool predictionResistant) {
		Arrays.ValidateSegment(output, outputOff, outputLen);
		if (outputOff == 0 && outputLen == output.Length) {
			return Generate(output, additionalInput, predictionResistant);
		}
		byte[] part = new byte[outputLen];
		int made = Generate(part, additionalInput, predictionResistant);
		if (made >= 0) {
			part.CopyTo(output, outputOff);
		}
		Arrays.Clear(part);
		return made;
	}

	public virtual int Generate(byte[] output, byte[] additionalInput, bool predictionResistant) {
		System.ArgumentNullException.ThrowIfNull(output);
		// 1. If reseed_counter > reseed_interval, then return an indication that a
		// reseed is required.
		// 2. If (additional_input != Null), then do
		// 2.1 w = Hash (0x02 || V || additional_input).
		// 2.2 V = (V + w) mod 2^seedlen
		// .
		// 3. (returned_bits) = Hashgen (requested_number_of_bits, V).
		// 4. H = Hash (0x03 || V).
		// 5. V = (V + H + C + reseed_counter) mod 2^seedlen
		// .
		// 6. reseed_counter = reseed_counter + 1.
		// 7. Return SUCCESS, returned_bits, and the new values of V, C, and
		// reseed_counter for the new_working_state.
		int numberOfBits = output.Length * 8;
		if (numberOfBits > MAX_BITS_REQUEST) {
			throw new System.ArgumentException("Number of bits per request limited to " + MAX_BITS_REQUEST);
		}
		if (_reseedCounter > RESEED_MAX) {
			return -1;
		}
		if (predictionResistant) {
			Reseed(additionalInput);
			additionalInput = null;
		}
		// 2.
		if (additionalInput != null) {
			byte[] newInput = new byte[1 + _V.Length + additionalInput.Length];
			newInput[0] = 0x02;
			JavaSystem.Arraycopy(_V, 0, newInput, 1, _V.Length);
			// TODO: inOff / inLength
			JavaSystem.Arraycopy(additionalInput, 0, newInput, 1 + _V.Length, additionalInput.Length);
			byte[] w = Hash(newInput);
			AddTo(_V, w);
		}
		// 3.
		byte[] rv = Hashgen(_V, numberOfBits);
		// 4.
		byte[] subH = new byte[_V.Length + 1];
		JavaSystem.Arraycopy(_V, 0, subH, 1, _V.Length);
		subH[0] = 0x03;
		byte[] H = Hash(subH);
		// 5.
		AddTo(_V, H);
		AddTo(_V, _C);
		byte[] c = new byte[4];
		c[0] = (byte)(_reseedCounter >> 24);
		c[1] = (byte)(_reseedCounter >> 16);
		c[2] = (byte)(_reseedCounter >> 8);
		c[3] = (byte)_reseedCounter;
		AddTo(_V, c);
		_reseedCounter++;
		JavaSystem.Arraycopy(rv, 0, output, 0, output.Length);
		return numberOfBits;
	}

	private byte[] GetEntropy() {
		byte[] entropy = _entropySource.GetEntropy();
		if (entropy.Length < (_securityStrength + 7) / 8) {
			throw new System.InvalidOperationException("Insufficient entropy provided by entropy source");
		}
		return entropy;
	}

	// this will always add the shorter length byte array mathematically to the
	// longer length byte array.
	// be careful....
	private void AddTo(byte[] longer, byte[] shorter) {
		int carry = 0;
		for (int i = 1; i <= shorter.Length; i++) {
			int res = (longer[longer.Length - i] & 0xff) + (shorter[shorter.Length - i] & 0xff) + carry;
			carry = (res > 0xff) ? 1 : 0;
			longer[longer.Length - i] = (byte)res;
		}
		for (int i = shorter.Length + 1; i <= longer.Length; i++) {
			int res = (longer[longer.Length - i] & 0xff) + carry;
			carry = (res > 0xff) ? 1 : 0;
			longer[longer.Length - i] = (byte)res;
		}
	}

	/// <summary>Reseed the DRBG.</summary>
	/// <param name="additionalInput">additional input to be added to the DRBG in this step.</param>
	public virtual void Reseed(byte[] additionalInput) {
		// 1. seed_material = 0x01 || V || entropy_input || additional_input.
		//
		// 2. seed = Hash_df (seed_material, seedlen).
		//
		// 3. V = seed.
		//
		// 4. C = Hash_df ((0x00 || V), seedlen).
		//
		// 5. reseed_counter = 1.
		//
		// 6. Return V, C, and reseed_counter for the new_working_state.
		//
		// Comment: Precede with a byte of all zeros.
		byte[] entropy = GetEntropy();
		byte[] seedMaterial = Arrays.Concatenate(ONE, _V, entropy, additionalInput);
		byte[] seed = Utils.Hash_df(_digest, seedMaterial, _seedLength);
		_V = seed;
		byte[] subV = new byte[_V.Length + 1];
		subV[0] = 0x00;
		JavaSystem.Arraycopy(_V, 0, subV, 1, _V.Length);
		_C = Utils.Hash_df(_digest, subV, _seedLength);
		_reseedCounter = 1;
	}

	private byte[] Hash(byte[] input) {
		byte[] hash = new byte[_digest.GetDigestSize()];
		DoHash(input, hash);
		return hash;
	}

	private void DoHash(byte[] input, byte[] output) {
		_digest.BlockUpdate(input, 0, input.Length);
		_digest.DoFinal(output, 0);
	}

	// 1. m = [requested_number_of_bits / outlen]
	// 2. data = V.
	// 3. W = the Null string.
	// 4. For i = 1 to m
	// 4.1 wi = Hash (data).
	// 4.2 W = W || wi.
	// 4.3 data = (data + 1) mod 2^seedlen
	// .
	// 5. returned_bits = Leftmost (requested_no_of_bits) bits of W.
	private byte[] Hashgen(byte[] input, int lengthInBits) {
		int digestSize = _digest.GetDigestSize();
		int m = (lengthInBits / 8) / digestSize;
		byte[] data = new byte[input.Length];
		JavaSystem.Arraycopy(input, 0, data, 0, input.Length);
		byte[] W = new byte[lengthInBits / 8];
		byte[] dig = new byte[_digest.GetDigestSize()];
		for (int i = 0; i <= m; i++) {
			DoHash(data, dig);
			int bytesToCopy = ((W.Length - i * dig.Length) > dig.Length) ? dig.Length : (W.Length - i * dig.Length);
			JavaSystem.Arraycopy(dig, 0, W, i * dig.Length, bytesToCopy);
			AddTo(data, ONE);
		}
		return W;
	}

	static HashSP800Drbg() {
		ONE = new byte[] { 0x01 };
		seedlens = new Hashtable<object, object>();
		{
			seedlens.Put("SHA-1", Integers.ValueOf(440));
			seedlens.Put("SHA-224", Integers.ValueOf(440));
			seedlens.Put("SHA-256", Integers.ValueOf(440));
			seedlens.Put("SHA-512/256", Integers.ValueOf(440));
			seedlens.Put("SHA-512/224", Integers.ValueOf(440));
			seedlens.Put("SHA-384", Integers.ValueOf(888));
			seedlens.Put("SHA-512", Integers.ValueOf(888));
		}
	}
}
