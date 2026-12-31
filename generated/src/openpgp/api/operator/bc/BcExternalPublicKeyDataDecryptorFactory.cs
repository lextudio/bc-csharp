namespace Org.BouncyCastle.Bcpg.OpenPgp.Api.Operator.Bc;

using Org.BouncyCastle.Sharpen;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;
using BcPublicKeyCryptoCallback = Org.BouncyCastle.Bcpg.OpenPgp.Bc.BcPublicKeyCryptoCallback;
using BcPublicKeyDataDecryptorFactory = Org.BouncyCastle.Bcpg.OpenPgp.Bc.BcPublicKeyDataDecryptorFactory;
using OpenPgpKey = Org.BouncyCastle.Bcpg.OpenPgp.Api.OpenPgpKey;
using PgpException = Org.BouncyCastle.Bcpg.OpenPgp.PgpException;
using PgpKeyPair = Org.BouncyCastle.Bcpg.OpenPgp.PgpKeyPair;
using SecretKeyPacket = Org.BouncyCastle.Bcpg.SecretKeyPacket;

/// <summary>
/// Base class for a <see cref="BcPublicKeyDataDecryptorFactory"/> whose private key material is held outside
/// the OpenPGP key - typically on a hardware token - as described by
/// <see href="https://datatracker.ietf.org/doc/draft-ietf-openpgp-external-secrets/">OpenPGP External Secret
/// Keys</see> and signalled by <see cref="SecretKeyPacket.UsageExternal"/>.
/// </summary>
/// <remarks>
/// <para>
/// All session-key recovery logic (packet parsing, length checks, the RFC 6637 / RFC 9580 KDF and key
/// unwrap) is inherited from <see cref="BcPublicKeyDataDecryptorFactory"/>; a subclass supplies only the raw
/// private-key operation by implementing <see cref="BcExternalPublicKeyDataDecryptorFactory.ExternalKeyCryptoCallback"/>.
/// </para><para>
/// Note that a secret key handled through this class need not actually be external: if the supplied key
/// does carry usable software key material, <see cref="BcExternalPublicKeyDataDecryptorFactory.GetCryptoCallback"/> returns the inherited software
/// callback so the (much cheaper) in-process path is used instead.</para>
/// </remarks>
public abstract partial class BcExternalPublicKeyDataDecryptorFactory : BcPublicKeyDataDecryptorFactory {
	private readonly OpenPgpKey.OpenPgpSecretKey secretKey;

	/// <summary>Create a decryptor factory for the given secret key.</summary>
	/// <param name="secretKey">the (typically external) OpenPGP secret key</param>
	/// <exception cref="PgpException">if the key cannot be unlocked</exception>
	public BcExternalPublicKeyDataDecryptorFactory(OpenPgpKey.OpenPgpSecretKey secretKey) : base(Unlock(secretKey)) {
		this.secretKey = secretKey;
	}

	/// <summary>Return the secret key this factory decrypts for.</summary>
	/// <value>secret key</value>
	protected virtual OpenPgpKey.OpenPgpSecretKey SecretKey {
		get {
			return secretKey;
		}
	}

	private static PgpKeyPair Unlock(OpenPgpKey.OpenPgpSecretKey secretKey) {
		OpenPgpKey.OpenPgpPrivateKey privKey = secretKey.Unlock();
		if (privKey == null) {
			// external key: there is no private key packet to unlock, the public half is enough
			return new PgpKeyPair(secretKey.PGPPublicKey, null);
		}
		return privKey.KeyPair;
	}

	protected override BcPublicKeyCryptoCallback GetCryptoCallback(AsymmetricKeyParameter privKey) {
		// if software key material is available we can skip the costly hardware round trip
		if (!secretKey.PGPSecretKey.IsExternalKey) {
			return base.GetCryptoCallback(privKey);
		}
		return ExternalKeyCryptoCallback;
	}

	/// <summary>Return the callback routing the raw private-key operation to the external device.</summary>
	/// <value>crypto callback for the externally-held key</value>
	public abstract BcPublicKeyCryptoCallback ExternalKeyCryptoCallback { get; }
}
