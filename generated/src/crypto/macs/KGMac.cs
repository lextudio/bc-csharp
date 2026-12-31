namespace Org.BouncyCastle.Crypto.Macs;

using Org.BouncyCastle.Sharpen;
using AeadParameters = Org.BouncyCastle.Crypto.Parameters.AeadParameters;
using DataLengthException = Org.BouncyCastle.Crypto.DataLengthException;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using IMac = Org.BouncyCastle.Crypto.IMac;
using InvalidCipherTextException = Org.BouncyCastle.Crypto.InvalidCipherTextException;
using KeyParameter = Org.BouncyCastle.Crypto.Parameters.KeyParameter;
using KgcmBlockCipher = Org.BouncyCastle.Crypto.Modes.KgcmBlockCipher;
using ParametersWithIV = Org.BouncyCastle.Crypto.Parameters.ParametersWithIV;

/// <summary>
/// The GMAC specialisation of Galois/Counter mode (GCM) detailed in NIST Special Publication
/// 800-38D as adapted for the Kalyna version of GCM.
/// </summary>
/// <remarks>
/// <para>
/// KGMac is an invocation of the KGCM mode where no data is encrypted (i.e. all input data to the Mac
/// is processed as additional authenticated data with the underlying KGCM block cipher).
/// </para><para>
/// DSTU 7624:2014 sec. 12.1 does not define the MAC of an empty message, so doFinal throws a
/// <see cref="DataLengthException"/> if no input has been supplied.</para>
/// </remarks>
public partial class KGMac : IMac {
	private readonly KgcmBlockCipher cipher;

	private readonly int macSizeBits;

	/// <summary>Creates a KGMAC based on the operation of a block cipher in GCM mode.</summary>
	/// <param name="cipher">the cipher to be used in GCM mode to generate the MAC.</param>
	/// <remarks>This will produce an authentication code the length of the block size of the cipher.</remarks>
	public KGMac(KgcmBlockCipher cipher) {
		// use of this confused flow analyser in some earlier JDKs
		this.cipher = cipher;
		this.macSizeBits = cipher.UnderlyingCipher.GetBlockSize() * 8;
	}

	/// <summary>Creates a GMAC based on the operation of a 128 bit block cipher in GCM mode.</summary>
	/// <param name="macSizeBits">
	/// the mac size to generate, in bits. Must be a multiple of 8 and &gt;= 32 and &lt;= 128.
	///            Sizes less than 96 are not recommended, but are supported for specialized applications.
	/// </param>
	/// <param name="cipher">the cipher to be used in GCM mode to generate the MAC.</param>
	public KGMac(KgcmBlockCipher cipher, int macSizeBits) {
		this.cipher = cipher;
		this.macSizeBits = macSizeBits;
	}

	/// <summary>
	/// Initialises the GMAC - requires a <see cref="ParametersWithIV"/> providing a <see cref="KeyParameter"/>
	/// and a nonce.
	/// </summary>
	public virtual void Init(ICipherParameters @params) {
		if (@params is ParametersWithIV) {
			ParametersWithIV param = (ParametersWithIV)@params;
			byte[] iv = param.IV;
			KeyParameter keyParam = (KeyParameter)param.Parameters;
			// GCM is always operated in encrypt mode to calculate MAC
			cipher.Init(true, new AeadParameters(keyParam, macSizeBits, iv));
		}
		else {
			throw new System.ArgumentException("KGMAC requires ParametersWithIV");
		}
	}

	public virtual string AlgorithmName {
		get {
			return cipher.UnderlyingCipher.AlgorithmName + "-KGMAC";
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
		try {
			return cipher.DoFinal(@out, outOff);
		}
		catch (InvalidCipherTextException e) {
			// Impossible in encrypt mode
			throw new System.InvalidOperationException(Strings.Of(e));
		}
	}

	public virtual void Reset() {
		cipher.Reset();
	}
}
