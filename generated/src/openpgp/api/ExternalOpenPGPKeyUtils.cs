namespace Org.BouncyCastle.Bcpg.OpenPgp.Api;

using Org.BouncyCastle.Sharpen;
using KeyIdentifier = Org.BouncyCastle.Bcpg.KeyIdentifier;
using PgpPublicKey = Org.BouncyCastle.Bcpg.OpenPgp.PgpPublicKey;
using PgpSecretKey = Org.BouncyCastle.Bcpg.OpenPgp.PgpSecretKey;
using PgpSecretKeyRing = Org.BouncyCastle.Bcpg.OpenPgp.PgpSecretKeyRing;
using PublicSubkeyPacket = Org.BouncyCastle.Bcpg.PublicSubkeyPacket;
using SecretKeyPacket = Org.BouncyCastle.Bcpg.SecretKeyPacket;
using SecretSubkeyPacket = Org.BouncyCastle.Bcpg.SecretSubkeyPacket;

/// <summary>
/// Utility class for converting OpenPGP keys to external keys.
/// Some methods expect a boolean "bestEffort", whose value has the following meaning:
/// </summary>
/// <remarks>
/// <list type="bullet">
///     <item><description>true: Applications shall use a best-effort method to find the external device carrying the key.</description></item>
///     <item><description>false: Secret key material is marked as unavailable.</description></item>
/// </list>
/// </remarks>
public partial class ExternalOpenPgpKeyUtils {
	private readonly OpenPgpImplementation implementation;

	public ExternalOpenPgpKeyUtils(OpenPgpImplementation implementation) {
		this.implementation = implementation;
	}

	/// <summary>
	/// Turn an <see cref="OpenPgpCertificate"/> into an external <see cref="OpenPgpKey"/> with all component keys
	/// changed into external secret keys with "best-effort" locator hint.
	/// </summary>
	/// <param name="certificate">certificate</param>
	/// <returns>external key</returns>
	public virtual OpenPgpKey FromCertificate(OpenPgpCertificate certificate) {
		return FromCertificate(certificate, true);
	}

	/// <summary>
	/// Turn an <see cref="OpenPgpCertificate"/> into an external <see cref="OpenPgpKey"/> with all component keys
	/// changed into external secret keys.
	/// If
	/// </summary>
	/// <param name="certificate">certificate</param>
	/// <param name="bestEffort">best-effort if true, unavailable otherwise</param>
	/// <returns>external key</returns>
	/// <remarks>
	/// <code>bestEffort</code> is <code>true</code> all keys are marked with the best-effort locator hint.
	/// If <code>bestEffort</code> is <code>false</code> the keys are marked as unavailable.
	/// </remarks>
	public virtual OpenPgpKey FromCertificate(OpenPgpCertificate certificate, bool bestEffort) {
		return FromCertificate(certificate, Hint(bestEffort));
	}

	/// <summary>
	/// Turn an <see cref="OpenPgpCertificate"/> into an external <see cref="OpenPgpKey"/> with all component keys
	/// changed into external secret keys.
	/// All component keys will carry the passed in
	/// </summary>
	/// <param name="certificate">certificate</param>
	/// <param name="locatorHint">locator hint encoding</param>
	/// <returns>external key</returns>
	/// <remarks><code>locatorHint</code>.</remarks>
	public virtual OpenPgpKey FromCertificate(OpenPgpCertificate certificate, byte[] locatorHint) {
		List<PgpSecretKey> keys = new ArrayList<PgpSecretKey>();
		foreach (OpenPgpCertificate.OpenPgpComponentKey componentKey in certificate.Keys) {
			PgpPublicKey publicKey = componentKey.PGPPublicKey;
			keys.Add(ToExternalKey(publicKey, locatorHint));
		}
		return new OpenPgpKey(new PgpSecretKeyRing(keys), implementation);
	}

	/// <summary>
	/// Turn an <see cref="OpenPgpKey"/> into an external <see cref="OpenPgpKey"/>, marking all component keys
	/// with the "best-effort" locator hint.
	/// </summary>
	/// <param name="key">OpenPGP key</param>
	/// <returns>external OpenPGP key</returns>
	public virtual OpenPgpKey ToExternalKey(OpenPgpKey key) {
		return ToExternalKey(key, true);
	}

	/// <summary>
	/// Turn an <see cref="OpenPgpKey"/> into an external <see cref="OpenPgpKey"/>.
	/// If
	/// </summary>
	/// <param name="key">OpenPGP key</param>
	/// <param name="bestEffort">best-effort if true, unavailable otherwise</param>
	/// <returns>external OpenPGP key</returns>
	/// <remarks>
	/// <code>bestEffort</code> is <code>true</code> all keys are marked with the best-effort locator hint.
	/// If <code>bestEffort</code> is <code>false</code> the keys are marked as unavailable.
	/// </remarks>
	public virtual OpenPgpKey ToExternalKey(OpenPgpKey key, bool bestEffort) {
		return ToExternalKey(key, Hint(bestEffort));
	}

	/// <summary>
	/// Turn an <see cref="OpenPgpKey"/> into an external <see cref="OpenPgpKey"/>.
	/// All component keys will carry the passed-in
	/// </summary>
	/// <param name="key">OpenPGP key</param>
	/// <param name="locatorHint">locator hint encoding</param>
	/// <returns>external OpenPGP key</returns>
	/// <remarks><code>locatorHint</code>.</remarks>
	public virtual OpenPgpKey ToExternalKey(OpenPgpKey key, byte[] locatorHint) {
		List<OpenPgpKey.OpenPgpSecretKey> secretKeys = new ArrayList<OpenPgpKey.OpenPgpSecretKey>();
		foreach (OpenPgpKey.OpenPgpSecretKey sk in key.SecretKeys.Values()) {
			secretKeys.Add(new OpenPgpKey.OpenPgpSecretKey(sk.PublicKey, ToExternalKey(sk.PGPSecretKey, locatorHint), implementation.PbeSecretKeyDecryptorBuilderProvider()));
		}
		return new OpenPgpKey(secretKeys, implementation);
	}

	/// <summary>
	/// Turn a single <see cref="OpenPgpKey.OpenPgpSecretKey"/> into an external <see cref="OpenPgpKey.OpenPgpSecretKey"/>.
	/// If
	/// </summary>
	/// <param name="key">secret key</param>
	/// <param name="bestEffort">best-effort if true, unavailable otherwise</param>
	/// <returns>external secret key</returns>
	/// <remarks>
	/// <code>bestEffort</code> is <code>true</code> the key is marked with the best-effort locator hint.
	/// If <code>bestEffort</code> is <code>false</code> the key is marked as unavailable.
	/// </remarks>
	public virtual OpenPgpKey.OpenPgpSecretKey ToExternalKey(OpenPgpKey.OpenPgpSecretKey key, bool bestEffort) {
		return ToExternalKey(key, Hint(bestEffort));
	}

	/// <summary>
	/// Turn a single <see cref="OpenPgpKey.OpenPgpSecretKey"/> into an external <see cref="OpenPgpKey.OpenPgpSecretKey"/>.
	/// The key will carry the passed-in
	/// </summary>
	/// <param name="key">secret key</param>
	/// <param name="locatorHint">locator hint encoding</param>
	/// <returns>external secret key</returns>
	/// <remarks><code>locatorHint</code>.</remarks>
	public virtual OpenPgpKey.OpenPgpSecretKey ToExternalKey(OpenPgpKey.OpenPgpSecretKey key, byte[] locatorHint) {
		PgpSecretKey externalKey = ToExternalKey(key.PGPSecretKey, locatorHint);
		return new OpenPgpKey.OpenPgpSecretKey(key.PublicKey, externalKey, implementation.PbeSecretKeyDecryptorBuilderProvider());
	}

	/// <summary>
	/// Turn a single component key within the passed in <see cref="OpenPgpKey"/> into an external key, marking it
	/// with a "best-effort" locator hint.
	/// </summary>
	/// <param name="key">OpenPGP key</param>
	/// <param name="componentKey">identifier of the component key that shall be marked as external</param>
	/// <returns>OpenPGP key with the identified component key marked as external</returns>
	public virtual OpenPgpKey ToExternalKey(OpenPgpKey key, KeyIdentifier componentKey) {
		return ToExternalKey(key, componentKey, true);
	}

	/// <summary>
	/// Turn a single component key within the passed in <see cref="OpenPgpKey"/> into an external key.
	/// If
	/// </summary>
	/// <param name="key">OpenPGP key</param>
	/// <param name="componentKey">identifier of the component key that shall be marked as external</param>
	/// <param name="bestEffort">best-effort if true, unavailable otherwise</param>
	/// <returns>OpenPGP key with the identified component key marked as external</returns>
	/// <remarks>
	/// <code>bestEffort</code> is <code>true</code> the key is marked with the best-effort locator hint.
	/// If <code>bestEffort</code> is <code>false</code> the key is marked as unavailable.
	/// </remarks>
	public virtual OpenPgpKey ToExternalKey(OpenPgpKey key, KeyIdentifier componentKey, bool bestEffort) {
		return ToExternalKey(key, componentKey, Hint(bestEffort));
	}

	/// <summary>
	/// Turn a single component key within the passed in <see cref="OpenPgpKey"/> into an external key.
	/// The component key will carry the passed in
	/// </summary>
	/// <param name="key">OpenPGP key</param>
	/// <param name="componentKey">identifier of the component key that shall be marked as external</param>
	/// <param name="locatorHint">locator hint encoding</param>
	/// <returns>OpenPGP key with the identified component key marked as external</returns>
	/// <remarks><code>locatorHint</code>.</remarks>
	public virtual OpenPgpKey ToExternalKey(OpenPgpKey key, KeyIdentifier componentKey, byte[] locatorHint) {
		List<OpenPgpKey.OpenPgpSecretKey> secretKeys = new ArrayList<OpenPgpKey.OpenPgpSecretKey>();
		foreach (OpenPgpKey.OpenPgpSecretKey sk in key.SecretKeys.Values()) {
			if (sk.KeyIdentifier.MatchesExplicit(componentKey)) {
				secretKeys.Add(new OpenPgpKey.OpenPgpSecretKey(sk.PublicKey, ToExternalKey(sk.PGPSecretKey, locatorHint), implementation.PbeSecretKeyDecryptorBuilderProvider()));
			}
			else {
				secretKeys.Add(sk);
			}
		}
		return new OpenPgpKey(secretKeys, implementation);
	}

	/// <summary>
	/// Turn a single <see cref="PgpSecretKey"/> into an external <see cref="PgpSecretKey"/>.
	/// If
	/// </summary>
	/// <param name="secretKey">secret key</param>
	/// <param name="bestEffort">best-effort if true, unavailable otherwise</param>
	/// <returns>external secret key</returns>
	/// <remarks>
	/// <code>bestEffort</code> is <code>true</code> the key is marked with the best-effort locator hint.
	/// If <code>bestEffort</code> is <code>false</code> the key is marked as unavailable.
	/// </remarks>
	public static PgpSecretKey ToExternalKey(PgpSecretKey secretKey, bool bestEffort) {
		return ToExternalKey(secretKey, Hint(bestEffort));
	}

	/// <summary>
	/// Turn a single <see cref="PgpSecretKey"/> into an external <see cref="PgpSecretKey"/>.
	/// The key will carry the passed-in
	/// </summary>
	/// <param name="secretKey">secret key</param>
	/// <param name="locatorHint">locator hint encoding</param>
	/// <returns>external secret key</returns>
	/// <remarks><code>locatorHint</code>.</remarks>
	public static PgpSecretKey ToExternalKey(PgpSecretKey secretKey, byte[] locatorHint) {
		return ToExternalKey(secretKey.PublicKey, locatorHint);
	}

	/// <summary>
	/// Turn a single <see cref="PgpPublicKey"/> into an external <see cref="PgpSecretKey"/>.
	/// If
	/// </summary>
	/// <param name="publicKey">public key</param>
	/// <param name="bestEffort">best-effort if true, unavailable otherwise</param>
	/// <returns>external secret key</returns>
	/// <remarks>
	/// <code>bestEffort</code> is <code>true</code> the key is marked with the best-effort locator hint.
	/// If <code>bestEffort</code> is <code>false</code> the key is marked as unavailable.
	/// </remarks>
	public static PgpSecretKey ToExternalKey(PgpPublicKey publicKey, bool bestEffort) {
		return ToExternalKey(publicKey, Hint(bestEffort));
	}

	/// <summary>
	/// Turn a single <see cref="PgpPublicKey"/> into an external <see cref="PgpSecretKey"/>.
	/// The key will carry the passed-in
	/// </summary>
	/// <param name="publicKey">public key</param>
	/// <param name="locatorHint">locator hint encoding</param>
	/// <returns>external secret key</returns>
	/// <remarks><code>locatorHint</code>.</remarks>
	public static PgpSecretKey ToExternalKey(PgpPublicKey publicKey, byte[] locatorHint) {
		if (publicKey.IsMasterKey) {
			return new PgpSecretKey(new SecretKeyPacket(publicKey.PublicKeyPacket, locatorHint), publicKey);
		}
		else {
			return new PgpSecretKey(new SecretSubkeyPacket((PublicSubkeyPacket)publicKey.PublicKeyPacket, locatorHint), publicKey);
		}
	}

	private static byte[] Hint(bool bestEffort) {
		if (bestEffort) {
			// Best Effort
			return new byte[] { 0 };
		}
		// Unavailable
		return new byte[0];
	}
}
