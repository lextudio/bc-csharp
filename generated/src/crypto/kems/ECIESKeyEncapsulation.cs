namespace Org.BouncyCastle.Crypto.Kems;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using ConstraintUtils = Org.BouncyCastle.Crypto.Constraints.ConstraintUtils;
using CryptoServicePurpose = Org.BouncyCastle.Crypto.CryptoServicePurpose;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using DefaultServiceProperties = Org.BouncyCastle.Crypto.Constraints.DefaultServiceProperties;
using ECKeyParameters = Org.BouncyCastle.Crypto.Parameters.ECKeyParameters;
using ECPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.ECPrivateKeyParameters;
using ECPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.ECPublicKeyParameters;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using IDerivationFunction = Org.BouncyCastle.Crypto.IDerivationFunction;
using IKeyEncapsulation = Org.BouncyCastle.Crypto.IKeyEncapsulation;
using ISecretWithEncapsulation = Org.BouncyCastle.Crypto.ISecretWithEncapsulation;
using KeyParameter = Org.BouncyCastle.Crypto.Parameters.KeyParameter;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

/// <summary>The ECIES Key Encapsulation Mechanism (ECIES-KEM) from ISO 18033-2.</summary>
/// <remarks>Deprecated. use ECIESKEMGenerator, ECIESKEMExtractor</remarks>
public partial class EciesKeyEncapsulation : IKeyEncapsulation {
	private IDerivationFunction kdf;

	private SecureRandom rnd;

	private ECKeyParameters key;

	private bool CofactorMode;

	private bool OldCofactorMode;

	private bool SingleHashMode;

	/// <summary>Set up the ECIES-KEM.</summary>
	/// <param name="kdf">the key derivation function to be used.</param>
	/// <param name="rnd">the random source for the session key.</param>
	public EciesKeyEncapsulation(IDerivationFunction kdf, SecureRandom rnd) {
		this.kdf = kdf;
		this.rnd = rnd;
		this.CofactorMode = false;
		this.OldCofactorMode = false;
		this.SingleHashMode = false;
	}

	/// <summary>Set up the ECIES-KEM.</summary>
	/// <param name="kdf">the key derivation function to be used.</param>
	/// <param name="rnd">the random source for the session key.</param>
	/// <param name="cofactorMode">if true use the new cofactor ECDH.</param>
	/// <param name="oldCofactorMode">if true use the old cofactor ECDH.</param>
	/// <param name="singleHashMode">if true use single hash mode.</param>
	public EciesKeyEncapsulation(IDerivationFunction kdf, SecureRandom rnd, bool cofactorMode, bool oldCofactorMode, bool singleHashMode) {
		this.kdf = kdf;
		this.rnd = rnd;
		// If both cofactorMode and oldCofactorMode are set to true
		// then the implementation will use the new cofactor ECDH
		this.CofactorMode = cofactorMode;
		// https://www.shoup.net/iso/std4.pdf, Page 34.
		if (cofactorMode) {
			this.OldCofactorMode = false;
		}
		else {
			this.OldCofactorMode = oldCofactorMode;
		}
		this.SingleHashMode = singleHashMode;
	}

	/// <summary>Initialise the ECIES-KEM.</summary>
	/// <param name="key">the recipient's public (for encryption) or private (for decryption) key.</param>
	public virtual void Init(ICipherParameters key) {
		if (!(key is ECKeyParameters)) {
			throw new System.ArgumentException("EC key required");
		}
		else {
			this.key = (ECKeyParameters)key;
		}
		CryptoServicesRegistrar.CheckConstraints(new DefaultServiceProperties("ECIESKem", ConstraintUtils.BitsOfSecurityFor(this.key.Parameters.Curve), key, CryptoServicePurpose.Any));
	}

	/// <summary>Generate and encapsulate a random session key.</summary>
	/// <param name="out">the output buffer for the encapsulated key.</param>
	/// <param name="outOff">the offset for the output buffer.</param>
	/// <param name="keyLen">the length of the session key.</param>
	/// <returns>the random session key.</returns>
	/// <remarks>Deprecated. use ECIESKEMGenerator</remarks>
	public virtual ICipherParameters Encrypt(byte[] @out, int outOff, int keyLen) {
		if (!(key is ECPublicKeyParameters)) {
			throw new System.ArgumentException("Public key required for encryption");
		}
		EcieskemGenerator kemGen = new EcieskemGenerator(keyLen, kdf, rnd, CofactorMode, OldCofactorMode, SingleHashMode);
		ISecretWithEncapsulation secEnc = kemGen.GenerateEncapsulated(key);
		byte[] encLen = secEnc.Encapsulation;
		JavaSystem.Arraycopy(encLen, 0, @out, outOff, encLen.Length);
		return new KeyParameter(secEnc.Secret);
	}

	/// <summary>Generate and encapsulate a random session key.</summary>
	/// <param name="out">the output buffer for the encapsulated key.</param>
	/// <param name="keyLen">the length of the session key.</param>
	/// <returns>the random session key.</returns>
	/// <remarks>Deprecated. use ECIESKEMGenerator</remarks>
	public virtual ICipherParameters Encrypt(byte[] @out, int keyLen) {
		return Encrypt(@out, 0, keyLen);
	}

	/// <summary>Decrypt an encapsulated session key.</summary>
	/// <param name="in">the input buffer for the encapsulated key.</param>
	/// <param name="inOff">the offset for the input buffer.</param>
	/// <param name="inLen">the length of the encapsulated key.</param>
	/// <param name="keyLen">the length of the session key.</param>
	/// <returns>the session key.</returns>
	/// <remarks>Deprecated. use ECIESKEMExtractor</remarks>
	public virtual ICipherParameters Decrypt(byte[] @in, int inOff, int inLen, int keyLen) {
		if (!(key is ECPrivateKeyParameters)) {
			throw new System.ArgumentException("Private key required for encryption");
		}
		ECPrivateKeyParameters prvKey = (ECPrivateKeyParameters)key;
		EcieskemExtractor kemExt = new EcieskemExtractor(prvKey, keyLen, kdf, CofactorMode, OldCofactorMode, SingleHashMode);
		byte[] secret = kemExt.ExtractSecret(Arrays.CopyOfRange(@in, inOff, inOff + inLen));
		return new KeyParameter(secret);
	}

	/// <summary>Decrypt an encapsulated session key.</summary>
	/// <param name="in">the input buffer for the encapsulated key.</param>
	/// <param name="keyLen">the length of the session key.</param>
	/// <returns>the session key.</returns>
	/// <remarks>Deprecated. use ECIESKEMExtractor</remarks>
	public virtual ICipherParameters Decrypt(byte[] @in, int keyLen) {
		return Decrypt(@in, 0, @in.Length, keyLen);
	}
}
