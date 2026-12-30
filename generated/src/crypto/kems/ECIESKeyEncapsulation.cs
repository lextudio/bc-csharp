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

/*
 * The ECIES Key Encapsulation Mechanism (ECIES-KEM) from ISO 18033-2.
 * @deprecated use ECIESKEMGenerator, ECIESKEMExtractor
 */
public partial class EciesKeyEncapsulation : IKeyEncapsulation {
	private IDerivationFunction kdf;

	private SecureRandom rnd;

	private ECKeyParameters key;

	private bool CofactorMode;

	private bool OldCofactorMode;

	private bool SingleHashMode;

	/*
	 * Set up the ECIES-KEM.
	 *
	 * @param kdf the key derivation function to be used.
	 * @param rnd the random source for the session key.
	 */
	public EciesKeyEncapsulation(IDerivationFunction kdf, SecureRandom rnd) {
		this.kdf = kdf;
		this.rnd = rnd;
		this.CofactorMode = false;
		this.OldCofactorMode = false;
		this.SingleHashMode = false;
	}

	/*
	 * Set up the ECIES-KEM.
	 *
	 * @param kdf             the key derivation function to be used.
	 * @param rnd             the random source for the session key.
	 * @param cofactorMode    if true use the new cofactor ECDH.
	 * @param oldCofactorMode if true use the old cofactor ECDH.
	 * @param singleHashMode  if true use single hash mode.
	 */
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

	/*
	 * Initialise the ECIES-KEM.
	 *
	 * @param key the recipient's public (for encryption) or private (for decryption) key.
	 */
	public virtual void Init(ICipherParameters key) {
		if (!(key is ECKeyParameters)) {
			throw new System.ArgumentException("EC key required");
		}
		else {
			this.key = (ECKeyParameters)key;
		}
		CryptoServicesRegistrar.CheckConstraints(new DefaultServiceProperties("ECIESKem", ConstraintUtils.BitsOfSecurityFor(this.key.Parameters.Curve), key, CryptoServicePurpose.ANY));
	}

	/*
	 * Generate and encapsulate a random session key.
	 *
	 * @param out    the output buffer for the encapsulated key.
	 * @param outOff the offset for the output buffer.
	 * @param keyLen the length of the session key.
	 * @return the random session key.
	 * @deprecated use ECIESKEMGenerator
	 */
	public virtual ICipherParameters Encrypt(byte[] @out, int outOff, int keyLen) {
		if (!(key is ECPublicKeyParameters)) {
			throw new System.ArgumentException("Public key required for encryption");
		}
		EcieskemGenerator kemGen = new EcieskemGenerator(keyLen, kdf, rnd, CofactorMode, OldCofactorMode, SingleHashMode);
		ISecretWithEncapsulation secEnc = kemGen.GenerateEncapsulated(key);
		byte[] encLen = secEnc.GetEncapsulation();
		JavaSystem.Arraycopy(encLen, 0, @out, outOff, encLen.Length);
		return new KeyParameter(secEnc.GetSecret());
	}

	/*
	 * Generate and encapsulate a random session key.
	 *
	 * @param out    the output buffer for the encapsulated key.
	 * @param keyLen the length of the session key.
	 * @return the random session key.
	 * @deprecated use ECIESKEMGenerator
	 */
	public virtual ICipherParameters Encrypt(byte[] @out, int keyLen) {
		return Encrypt(@out, 0, keyLen);
	}

	/*
	 * Decrypt an encapsulated session key.
	 *
	 * @param in     the input buffer for the encapsulated key.
	 * @param inOff  the offset for the input buffer.
	 * @param inLen  the length of the encapsulated key.
	 * @param keyLen the length of the session key.
	 * @return the session key.
	 * @deprecated use ECIESKEMExtractor
	 */
	public virtual ICipherParameters Decrypt(byte[] @in, int inOff, int inLen, int keyLen) {
		if (!(key is ECPrivateKeyParameters)) {
			throw new System.ArgumentException("Private key required for encryption");
		}
		ECPrivateKeyParameters prvKey = (ECPrivateKeyParameters)key;
		EcieskemExtractor kemExt = new EcieskemExtractor(prvKey, keyLen, kdf, CofactorMode, OldCofactorMode, SingleHashMode);
		byte[] secret = kemExt.ExtractSecret(Arrays.CopyOfRange(@in, inOff, inOff + inLen));
		return new KeyParameter(secret);
	}

	/*
	 * Decrypt an encapsulated session key.
	 *
	 * @param in     the input buffer for the encapsulated key.
	 * @param keyLen the length of the session key.
	 * @return the session key.
	 * @deprecated use ECIESKEMExtractor
	 */
	public virtual ICipherParameters Decrypt(byte[] @in, int keyLen) {
		return Decrypt(@in, 0, @in.Length, keyLen);
	}
}
