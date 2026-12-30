namespace Org.BouncyCastle.Bcpg.OpenPgp.Api.Operator.Bc;

using Org.BouncyCastle.Sharpen;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;
using BcPublicKeyCryptoCallback = Org.BouncyCastle.Bcpg.OpenPgp.Bc.BcPublicKeyCryptoCallback;
using BcPublicKeyDataDecryptorFactory = Org.BouncyCastle.Bcpg.OpenPgp.Bc.BcPublicKeyDataDecryptorFactory;
using OpenPgpKey = Org.BouncyCastle.Bcpg.OpenPgp.Api.OpenPgpKey;
using PgpKeyPair = Org.BouncyCastle.Bcpg.OpenPgp.PgpKeyPair;

/*
 * Base class for a {@link BcPublicKeyDataDecryptorFactory} whose private key material is held outside
 * the OpenPGP key - typically on a hardware token - as described by
 * <a href="https://datatracker.ietf.org/doc/draft-ietf-openpgp-external-secrets/">OpenPGP External Secret
 * Keys</a> and signalled by {@link org.bouncycastle.bcpg.SecretKeyPacket#USAGE_EXTERNAL}.
 * <p>
 * All session-key recovery logic (packet parsing, length checks, the RFC 6637 / RFC 9580 KDF and key
 * unwrap) is inherited from {@link BcPublicKeyDataDecryptorFactory}; a subclass supplies only the raw
 * private-key operation by implementing {@link #getExternalKeyCryptoCallback()}.
 * <p>
 * Note that a secret key handled through this class need not actually be external: if the supplied key
 * does carry usable software key material, {@link #getCryptoCallback(AsymmetricKeyParameter)} returns the inherited software
 * callback so the (much cheaper) in-process path is used instead.
 */
public abstract partial class BcExternalPublicKeyDataDecryptorFactory : BcPublicKeyDataDecryptorFactory {
	private readonly OpenPgpKey.OpenPgpSecretKey secretKey;

	/*
	 * Create a decryptor factory for the given secret key.
	 *
	 * @param secretKey the (typically external) OpenPGP secret key
	 * @throws PGPException if the key cannot be unlocked
	 */
	public BcExternalPublicKeyDataDecryptorFactory(OpenPgpKey.OpenPgpSecretKey secretKey) : base(Unlock(secretKey)) {
		this.secretKey = secretKey;
	}

	/*
	 * Return the secret key this factory decrypts for.
	 *
	 * @return secret key
	 */
	protected virtual OpenPgpKey.OpenPgpSecretKey GetSecretKey() {
		return secretKey;
	}

	private static PgpKeyPair Unlock(OpenPgpKey.OpenPgpSecretKey secretKey) {
		OpenPgpKey.OpenPgpPrivateKey privKey = secretKey.Unlock();
		if (privKey == null) {
			// external key: there is no private key packet to unlock, the public half is enough
			return new PgpKeyPair(secretKey.GetPGPPublicKey(), null);
		}
		return privKey.GetKeyPair();
	}

	protected override BcPublicKeyCryptoCallback GetCryptoCallback(AsymmetricKeyParameter privKey) {
		// if software key material is available we can skip the costly hardware round trip
		if (!secretKey.GetPGPSecretKey().IsExternalKey()) {
			return base.GetCryptoCallback(privKey);
		}
		return GetExternalKeyCryptoCallback();
	}

	/*
	 * Return the callback routing the raw private-key operation to the external device.
	 *
	 * @return crypto callback for the externally-held key
	 */
	public abstract BcPublicKeyCryptoCallback GetExternalKeyCryptoCallback();
}
