namespace Org.BouncyCastle.Crypto.Macs;

using Org.BouncyCastle.Sharpen;
using AeadParameters = Org.BouncyCastle.Crypto.Parameters.AeadParameters;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using IGcmModeCipher = Org.BouncyCastle.Crypto.Modes.IGcmModeCipher;
using IMac = Org.BouncyCastle.Crypto.IMac;
using InvalidCipherTextException = Org.BouncyCastle.Crypto.InvalidCipherTextException;
using KeyParameter = Org.BouncyCastle.Crypto.Parameters.KeyParameter;
using OutputLengthException = Org.BouncyCastle.Crypto.OutputLengthException;
using ParametersWithIV = Org.BouncyCastle.Crypto.Parameters.ParametersWithIV;

/// <summary>
/// The GMAC specialisation of Galois/Counter mode (GCM) detailed in NIST Special Publication
/// 800-38D.
/// </summary>
/// <remarks>
/// <para>
/// GMac is an invocation of the GCM mode where no data is encrypted (i.e. all input data to the Mac
/// is processed as additional authenticated data with the underlying GCM block cipher).
/// </para><para>
/// A GMAC tag is a function of the key and nonce masking a hash of the input, so two tags under one
/// key and nonce over different inputs allow forgeries: each message needs a fresh nonce through
/// <see cref="GMac.Init"/>. After the first tag under a nonce, a further <see cref="GMac.DoFinal"/> (with or without a
/// <see cref="GMac.Reset"/>) is accepted only for the identical input, for which it returns the same tag; any
/// other input is refused with an IllegalStateException. The check is the underlying cipher's
/// verification of that tag in decryption mode.</para>
/// </remarks>
public partial class GMac : IMac {
	private readonly IGcmModeCipher cipher;

	private int macSizeBits;

	// the parameters the cipher was last initialised with, and the tag produced under them, if any
	private AeadParameters parameters;

	private byte[] tag;

	/// <summary>Creates a GMAC based on the operation of a block cipher in GCM mode.</summary>
	/// <param name="cipher">the cipher to be used in GCM mode to generate the MAC.</param>
	/// <remarks>This will produce an authentication code the length of the block size of the cipher.</remarks>
	public GMac(IGcmModeCipher cipher) {
		// use of this confused flow analyser in some earlier JDKs
		this.cipher = cipher;
		this.macSizeBits = 128;
	}

	/// <summary>Creates a GMAC based on the operation of a 128 bit block cipher in GCM mode.</summary>
	/// <param name="macSizeBits">
	/// the mac size to generate, in bits. Must be a multiple of 8 and &gt;= 32 and &lt;= 128.
	///            Sizes less than 96 are not recommended, but are supported for specialized applications.
	/// </param>
	/// <param name="cipher">the cipher to be used in GCM mode to generate the MAC.</param>
	public GMac(IGcmModeCipher cipher, int macSizeBits) {
		this.cipher = cipher;
		this.macSizeBits = macSizeBits;
	}

	/// <summary>
	/// Initialises the GMAC - requires either a <see cref="ParametersWithIV"/> providing a
	/// <see cref="KeyParameter"/> and a nonce, or an <see cref="AeadParameters"/> carrying the key, nonce and
	/// desired MAC size. When <see cref="AeadParameters"/> are supplied the MAC size they carry overrides
	/// the one passed to the constructor (this is the form used by RFC 9044 AES-GMAC, whose
	/// GMACParameters allow a 12 to 16 octet tag).
	/// </summary>
	public virtual void Init(ICipherParameters @params) {
		if (@params is AeadParameters) {
			AeadParameters param = (AeadParameters)@params;
			this.macSizeBits = param.MacSize;
			// GCM is always operated in encrypt mode to calculate MAC
			cipher.Init(true, param);
			this.parameters = param;
			this.tag = null;
		}
		else if (@params is ParametersWithIV) {
			ParametersWithIV param = (ParametersWithIV)@params;
			byte[] iv = param.IV;
			KeyParameter keyParam = (KeyParameter)param.Parameters;
			// GCM is always operated in encrypt mode to calculate MAC
			AeadParameters aeadParam = new AeadParameters(keyParam, macSizeBits, iv);
			cipher.Init(true, aeadParam);
			this.parameters = aeadParam;
			this.tag = null;
		}
		else {
			throw new System.ArgumentException("GMAC requires ParametersWithIV or AEADParameters");
		}
	}

	public virtual string AlgorithmName {
		get {
			return cipher.UnderlyingCipher.AlgorithmName + "-GMAC";
		}
	}

	public virtual int GetMacSize() {
		return macSizeBits / 8;
	}

	public virtual void Update(byte @in) {
		cipher.ProcessAadByte(@in);
	}

	public virtual void BlockUpdate(byte[] @in, int inOff, int len) {
		cipher.ProcessAadBytes(@in, inOff, len);
	}

	public virtual int DoFinal(byte[] @out, int outOff) {
		if (tag == null) {
			int len;
			try {
				len = cipher.DoFinal(@out, outOff);
			}
			catch (InvalidCipherTextException e) {
				// Impossible in encrypt mode
				throw new System.InvalidOperationException(Strings.Of(e));
			}
			tag = Arrays.CopyOfRange(@out, outOff, outOff + len);
			// from here on the cipher verifies the input against this tag
			cipher.Init(false, parameters);
			return len;
		}
		if (outOff > @out.Length - tag.Length) {
			throw new OutputLengthException("output buffer too short");
		}
		try {
			cipher.ProcessBytes(tag, 0, tag.Length, new byte[tag.Length], 0);
			cipher.DoFinal(new byte[tag.Length], 0);
		}
		catch (InvalidCipherTextException e) {
			cipher.Reset();
			throw new System.InvalidOperationException("GMAC cannot be reused with the same nonce over different data");
		}
		JavaSystem.Arraycopy(tag, 0, @out, outOff, tag.Length);
		return tag.Length;
	}

	public virtual void Reset() {
		cipher.Reset();
	}
}
