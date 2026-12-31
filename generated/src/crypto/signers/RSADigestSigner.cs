namespace Org.BouncyCastle.Crypto.Signers;

using Org.BouncyCastle.Sharpen;
using AlgorithmIdentifier = Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;
using CryptoException = Org.BouncyCastle.Crypto.CryptoException;
using DerNull = Org.BouncyCastle.Asn1.DerNull;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using DigestInfo = Org.BouncyCastle.Asn1.X509.DigestInfo;
using Exceptions = Org.BouncyCastle.Utilities.Exceptions;
using IAsn1Encoding = Org.BouncyCastle.Asn1.IAsn1Encoding;
using IAsymmetricBlockCipher = Org.BouncyCastle.Crypto.IAsymmetricBlockCipher;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using IDigest = Org.BouncyCastle.Crypto.IDigest;
using ISigner = Org.BouncyCastle.Crypto.ISigner;
using INistObjectIdentifiers = Org.BouncyCastle.Asn1.Nist.INistObjectIdentifiers;
using ParametersWithRandom = Org.BouncyCastle.Crypto.Parameters.ParametersWithRandom;
using Pkcs1Encoding = Org.BouncyCastle.Crypto.Encodings.Pkcs1Encoding;
using IPkcsObjectIdentifiers = Org.BouncyCastle.Asn1.Pkcs.IPkcsObjectIdentifiers;
using Properties = Org.BouncyCastle.Utilities.Properties;
using RsaBlindedEngine = Org.BouncyCastle.Crypto.Engines.RsaBlindedEngine;
using ITeleTrusTObjectIdentifiers = Org.BouncyCastle.Asn1.TeleTrust.ITeleTrusTObjectIdentifiers;
using IX509ObjectIdentifiers = Org.BouncyCastle.Asn1.X509.IX509ObjectIdentifiers;

public partial class RsaDigestSigner : ISigner {
	private readonly IAsymmetricBlockCipher rsaEngine = new Pkcs1Encoding(new RsaBlindedEngine());

	private readonly AlgorithmIdentifier algId;

	private readonly IDigest digest;

	private bool forSigning;

	private static readonly Hashtable<object, object> oidMap;

	public RsaDigestSigner(IDigest digest) : this(digest, (DerObjectIdentifier)oidMap.Get(digest.AlgorithmName)) {
	}

	public RsaDigestSigner(IDigest digest, DerObjectIdentifier digestOid) {
		this.digest = digest;
		if (digestOid != null) {
			this.algId = new AlgorithmIdentifier(digestOid, DerNull.Instance);
		}
		else {
			// NULL digester, match behaviour with DigestSignatureSpi
			this.algId = null;
		}
	}

	/// <remarks>Deprecated.</remarks>
	public virtual string AlgorithmName {
		get {
			return digest.AlgorithmName + "withRSA";
		}
	}

	/// <summary>Initialize the signer for signing or verification.</summary>
	/// <param name="forSigning">true if for signing, false otherwise</param>
	/// <param name="parameters">necessary parameters.</param>
	public virtual void Init(bool forSigning, ICipherParameters parameters) {
		this.forSigning = forSigning;
		AsymmetricKeyParameter k;
		if (parameters is ParametersWithRandom) {
			k = (AsymmetricKeyParameter)((ParametersWithRandom)parameters).Parameters;
		}
		else {
			k = (AsymmetricKeyParameter)parameters;
		}
		if (forSigning && !k.IsPrivate) {
			throw new System.ArgumentException("signing requires private key");
		}
		if (!forSigning && k.IsPrivate) {
			throw new System.ArgumentException("verification requires public key");
		}
		Reset();
		rsaEngine.Init(forSigning, parameters);
	}

	/// <summary>update the internal digest with the byte b</summary>
	public virtual void Update(byte input) {
		digest.Update(input);
	}

	/// <summary>update the internal digest with the byte array in</summary>
	public virtual void BlockUpdate(byte[] input, int inOff, int length) {
		digest.BlockUpdate(input, inOff, length);
	}

	/// <summary>
	/// Generate a signature for the message we've been loaded with using the key
	/// we were initialised with.
	/// </summary>
	public virtual byte[] GenerateSignature() {
		if (!forSigning) {
			throw new System.InvalidOperationException("RSADigestSigner not initialised for signature generation.");
		}
		byte[] hash = new byte[digest.GetDigestSize()];
		digest.DoFinal(hash, 0);
		try {
			byte[] data = DerEncode(hash);
			return rsaEngine.ProcessBlock(data, 0, data.Length);
		}
		catch (System.IO.IOException e) {
			throw new CryptoException("unable to encode signature: " + e.Message, e);
		}
	}

	/// <summary>
	/// return true if the internal state represents the signature described in
	/// the passed in array.
	/// </summary>
	public virtual bool VerifySignature(byte[] signature) {
		if (forSigning) {
			throw new System.InvalidOperationException("RSADigestSigner not initialised for verification");
		}
		byte[] hash = new byte[digest.GetDigestSize()];
		digest.DoFinal(hash, 0);
		byte[] sig;
		byte[] expected;
		try {
			sig = rsaEngine.ProcessBlock(signature, 0, signature.Length);
			expected = DerEncode(hash);
		}
		catch (System.Exception e) when (!Org.BouncyCastle.Sharpen.Throwables.IsError(e)) {
			return false;
		}
		if (sig.Length == expected.Length) {
			return Arrays.ConstantTimeAreEqual(sig, expected);
		}
		else if (sig.Length == expected.Length - 2 && !Properties.IsOverrideSet(Properties.Pkcs1StrictDigestinfo)) {
			int sigOffset = sig.Length - hash.Length - 2;
			int expectedOffset = expected.Length - hash.Length - 2;
			expected[1] = unchecked((byte)((sbyte)expected[1] - (2)));
			// adjust lengths
			expected[3] = unchecked((byte)((sbyte)expected[3] - (2)));
			int nonEqual = 0;
			// Compare the whole trailing OCTET STRING - tag, length and every hash byte. That region
			// is hash.length + 2 bytes
			for (int i = 0; i < hash.Length + 2; i++) {
				nonEqual |= ((sbyte)sig[sigOffset + i] ^ (sbyte)expected[expectedOffset + i]);
			}
			for (int i = 0; i < sigOffset; i++) {
				nonEqual |= ((sbyte)sig[i] ^ (sbyte)expected[i]);
				// check header less NULL
			}
			return nonEqual == 0;
		}
		else {
			Arrays.ConstantTimeAreEqual(expected, expected);
			// keep time "steady".
			return false;
		}
	}

	public virtual void Reset() {
		digest.Reset();
	}

	private byte[] DerEncode(byte[] hash) {
		if (algId == null) {
			try {
				// check hash is at least right format
				DigestInfo.GetInstance(hash);
				return hash;
			}
			catch (System.ArgumentException e) {
				throw Exceptions.IoException("malformed DigestInfo for NONEwithRSA hash: " + e.Message, e);
			}
		}
		DigestInfo dInfo = new DigestInfo(algId, hash);
		return dInfo.GetEncoded(IAsn1Encoding.Der);
	}

	static RsaDigestSigner() {
		oidMap = new Hashtable<object, object>();
		{
			// Null-digester is intentionally NOT on this mapping.
			oidMap.Put("RIPEMD128", ITeleTrusTObjectIdentifiers.RipeMD128);
			oidMap.Put("RIPEMD160", ITeleTrusTObjectIdentifiers.RipeMD160);
			oidMap.Put("RIPEMD256", ITeleTrusTObjectIdentifiers.RipeMD256);
			oidMap.Put("SHA-1", IX509ObjectIdentifiers.IdSha1);
			oidMap.Put("SHA-224", INistObjectIdentifiers.IdSha224);
			oidMap.Put("SHA-256", INistObjectIdentifiers.IdSha256);
			oidMap.Put("SHA-384", INistObjectIdentifiers.IdSha384);
			oidMap.Put("SHA-512", INistObjectIdentifiers.IdSha512);
			oidMap.Put("SHA-512/224", INistObjectIdentifiers.IdSha512_224);
			oidMap.Put("SHA-512/256", INistObjectIdentifiers.IdSha512_256);
			oidMap.Put("SHA3-224", INistObjectIdentifiers.IdSha3_224);
			oidMap.Put("SHA3-256", INistObjectIdentifiers.IdSha3_256);
			oidMap.Put("SHA3-384", INistObjectIdentifiers.IdSha3_384);
			oidMap.Put("SHA3-512", INistObjectIdentifiers.IdSha3_512);
			oidMap.Put("MD2", IPkcsObjectIdentifiers.Md2);
			oidMap.Put("MD4", IPkcsObjectIdentifiers.Md4);
			oidMap.Put("MD5", IPkcsObjectIdentifiers.Md5);
		}
	}
}
