namespace Org.BouncyCastle.Crypto.Prng.Drbg;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using IEntropySource = Org.BouncyCastle.Crypto.IEntropySource;
using IMac = Org.BouncyCastle.Crypto.IMac;
using KeyParameter = Org.BouncyCastle.Crypto.Parameters.KeyParameter;

/// <summary>A SP800-90A HMAC DRBG.</summary>
public partial class HMacSP800Drbg : ISP80090Drbg {
	private const long RESEED_MAX = 1L << (48 - 1);

	private const int MAX_BITS_REQUEST = 1 << (19 - 1);

	private byte[] _K;

	private byte[] _V;

	private long _reseedCounter;

	private IEntropySource _entropySource;

	private IMac _hMac;

	private int _securityStrength;

	/// <summary>Construct a SP800-90A Hash DRBG.</summary>
	/// <param name="hMac">Hash MAC to base the DRBG on.</param>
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
	public HMacSP800Drbg(IMac hMac, int securityStrength, IEntropySource entropySource, byte[] personalizationString, byte[] nonce) {
		if (securityStrength > Utils.GetMaxSecurityStrength(hMac)) {
			throw new System.ArgumentException("Requested security strength is not supported by the derivation function");
		}
		if (entropySource.EntropySize < securityStrength) {
			throw new System.ArgumentException("Not enough entropy for security strength required");
		}
		_securityStrength = securityStrength;
		_entropySource = entropySource;
		_hMac = hMac;
		byte[] entropy = GetEntropy();
		byte[] seedMaterial = Arrays.Concatenate(entropy, nonce, personalizationString);
		_K = new byte[hMac.GetMacSize()];
		_V = new byte[_K.Length];
		Arrays.Fill(_V, unchecked((byte)(1)));
		Hmac_DRBG_Update(seedMaterial);
		_reseedCounter = 1;
	}

	private void Hmac_DRBG_Update(byte[] seedMaterial) {
		Hmac_DRBG_Update_Func(seedMaterial, unchecked((byte)(0x00)));
		if (seedMaterial != null) {
			Hmac_DRBG_Update_Func(seedMaterial, unchecked((byte)(0x01)));
		}
	}

	private void Hmac_DRBG_Update_Func(byte[] seedMaterial, byte vValue) {
		_hMac.Init(new KeyParameter(_K));
		_hMac.BlockUpdate(_V, 0, _V.Length);
		_hMac.Update(vValue);
		if (seedMaterial != null) {
			_hMac.BlockUpdate(seedMaterial, 0, seedMaterial.Length);
		}
		_hMac.DoFinal(_K, 0);
		_hMac.Init(new KeyParameter(_K));
		_hMac.BlockUpdate(_V, 0, _V.Length);
		_hMac.DoFinal(_V, 0);
	}

	/// <summary>Return the block size (in bits) of the DRBG.</summary>
	/// <returns>the number of bits produced on each round of the DRBG.</returns>
	public virtual int BlockSize {
		get {
			return _V.Length * 8;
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
			Hmac_DRBG_Update(additionalInput);
		}
		// 3.
		byte[] rv = new byte[output.Length];
		int m = output.Length / _V.Length;
		_hMac.Init(new KeyParameter(_K));
		for (int i = 0; i < m; i++) {
			_hMac.BlockUpdate(_V, 0, _V.Length);
			_hMac.DoFinal(_V, 0);
			JavaSystem.Arraycopy(_V, 0, rv, i * _V.Length, _V.Length);
		}
		if (m * _V.Length < rv.Length) {
			_hMac.BlockUpdate(_V, 0, _V.Length);
			_hMac.DoFinal(_V, 0);
			JavaSystem.Arraycopy(_V, 0, rv, m * _V.Length, rv.Length - (m * _V.Length));
		}
		Hmac_DRBG_Update(additionalInput);
		_reseedCounter++;
		JavaSystem.Arraycopy(rv, 0, output, 0, output.Length);
		return numberOfBits;
	}

	/// <summary>Reseed the DRBG.</summary>
	/// <param name="additionalInput">additional input to be added to the DRBG in this step.</param>
	public virtual void Reseed(byte[] additionalInput) {
		byte[] entropy = GetEntropy();
		byte[] seedMaterial = Arrays.Concatenate(entropy, additionalInput);
		Hmac_DRBG_Update(seedMaterial);
		_reseedCounter = 1;
	}

	private byte[] GetEntropy() {
		byte[] entropy = _entropySource.GetEntropy();
		if (entropy.Length < (_securityStrength + 7) / 8) {
			throw new System.InvalidOperationException("Insufficient entropy provided by entropy source");
		}
		return entropy;
	}
}
