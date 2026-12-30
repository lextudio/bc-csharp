namespace Org.BouncyCastle.Bcpg.OpenPgp.Api;

using Org.BouncyCastle.Sharpen;
using PublicKeyPacket = Org.BouncyCastle.Bcpg.PublicKeyPacket;

/*
 * Main entry to the high level OpenPGP API.
 */
public abstract partial class OpenPgpApi {
	private readonly OpenPgpImplementation implementation;

	private readonly IOpenPgpPolicy policy;

	/*
	 * Instantiate an {@link OpenPGPApi} based on the given {@link OpenPGPImplementation}.
	 *
	 * @param implementation OpenPGP implementation
	 */
	public OpenPgpApi(OpenPgpImplementation implementation) : this(implementation, implementation.Policy()) {
	}

	/*
	 * Instantiate an {@link OpenPGPApi} object, passing in an {@link OpenPGPImplementation} and custom
	 * {@link OpenPGPPolicy}.
	 *
	 * @param implementation OpenPGP implementation
	 * @param policy algorithm policy
	 */
	public OpenPgpApi(OpenPgpImplementation implementation, IOpenPgpPolicy policy) {
		this.implementation = implementation;
		this.policy = policy;
	}

	/*
	 * Return an {@link OpenPGPKeyReader} which can be used to parse binary or ASCII armored
	 * {@link OpenPGPKey OpenPGPKeys} or {@link OpenPGPCertificate OpenPGPCertificates}.
	 *
	 * @return key reader
	 */
	public virtual OpenPgpKeyReader ReadKeyOrCertificate() {
		return new OpenPgpKeyReader(implementation, policy);
	}

	/*
	 * Return an {@link OpenPGPKeyGenerator} which can be used to generate {@link OpenPGPKey OpenPGPKeys}.
	 * This method returns a generator for OpenPGP v6 keys as defined by rfc9580.
	 *
	 * @return key generator
	 * @throws PGPException if the key generator cannot be set up
	 */
	public virtual OpenPgpKeyGenerator GenerateKey() {
		return GenerateKey(PublicKeyPacket.Version6);
	}

	/*
	 * Return an {@link OpenPGPKeyGenerator} which can be used to generate {@link OpenPGPKey OpenPGPKeys}
	 * of the given key version.
	 * Valid version numbers are:
	 * <ul>
	 *     <li>{@link PublicKeyPacket#VERSION_4} (rfc4880)</li>
	 *     <li>{@link PublicKeyPacket#VERSION_6} (rfc9580)</li>
	 *     <li>{@link PublicKeyPacket#LIBREPGP_5} (LibrePGP; experimental)</li>
	 * </ul>
	 *
	 * @param version key version number
	 * @return key generator
	 * @throws PGPException if the key generator cannot be set up
	 */
	public abstract OpenPgpKeyGenerator GenerateKey(int version);

	/*
	 * Return an {@link OpenPGPKeyGenerator} which can be used to generate {@link OpenPGPKey OpenPGPKeys}.
	 * The key and signatures will have a creation time of the passed creationTime.
	 * This method returns a generator for OpenPGP v6 keys as defined by rfc9580.
	 *
	 * @param creationTime key + signature creation time
	 * @return key generator
	 * @throws PGPException if the key generator cannot be set up
	 */
	public virtual OpenPgpKeyGenerator GenerateKey(Date creationTime) {
		return GenerateKey(PublicKeyPacket.Version6, creationTime);
	}

	/*
	 * Return an {@link OpenPGPKeyGenerator} which can be used to generate {@link OpenPGPKey OpenPGPKeys}
	 * of the given key version.
	 * The key and signatures will have a creation time of the passed creationTime.
	 * Valid version numbers are:
	 * <ul>
	 *     <li>{@link PublicKeyPacket#VERSION_4} (rfc4880)</li>
	 *     <li>{@link PublicKeyPacket#VERSION_6} (rfc9580)</li>
	 *     <li>{@link PublicKeyPacket#LIBREPGP_5} (LibrePGP; experimental)</li>
	 * </ul>
	 *
	 * @param version key version number
	 * @param creationTime key + signatures creation time
	 * @return key generator
	 * @throws PGPException if the key generator cannot be set up
	 */
	public abstract OpenPgpKeyGenerator GenerateKey(int version, Date creationTime);

	/*
	 * Return an {@link OpenPGPKeyGenerator} which can be used to generate {@link OpenPGPKey OpenPGPKeys}.
	 * The key and signatures will have a creation time of the passed creationTime.
	 * If aeadProtection is true, the key will use AEAD+Argon2 to protect the secret key material,
	 * otherwise it will use salted+iterated CFB mode.
	 * This method returns a generator for OpenPGP v6 keys as defined by rfc9580.
	 *
	 * @param creationTime key + signature creation time
	 * @param aeadProtection whether to use AEAD or CFB protection
	 * @return key generator
	 * @throws PGPException if the key generator cannot be set up
	 */
	public virtual OpenPgpKeyGenerator GenerateKey(Date creationTime, bool aeadProtection) {
		return GenerateKey(PublicKeyPacket.Version6, creationTime, aeadProtection);
	}

	/*
	 * Return an {@link OpenPGPKeyGenerator} which can be used to generate {@link OpenPGPKey OpenPGPKeys}
	 * of the given key version.
	 * The key and signatures will have a creation time of the passed creationTime.
	 * If aeadProtection is true, the key will use AEAD+Argon2 to protect the secret key material,
	 * otherwise it will use salted+iterated CFB mode.
	 * Valid version numbers are:
	 * <ul>
	 *     <li>{@link PublicKeyPacket#VERSION_4} (rfc4880)</li>
	 *     <li>{@link PublicKeyPacket#VERSION_6} (rfc9580)</li>
	 *     <li>{@link PublicKeyPacket#LIBREPGP_5} (LibrePGP; experimental)</li>
	 * </ul>
	 *
	 * @param creationTime key + signature creation time
	 * @param aeadProtection whether to use AEAD or CFB protection
	 * @return key generator
	 * @throws PGPException if the key generator cannot be set up
	 */
	public abstract OpenPgpKeyGenerator GenerateKey(int version, Date creationTime, bool aeadProtection);

	/*
	 * Create an inline-signed and/or encrypted OpenPGP message.
	 *
	 * @return message generator
	 */
	public virtual OpenPgpMessageGenerator SignAndOrEncryptMessage() {
		return new OpenPgpMessageGenerator(implementation, policy);
	}

	/*
	 * Create one or more detached signatures over some data.
	 *
	 * @return signature generator
	 */
	public virtual OpenPgpDetachedSignatureGenerator CreateDetachedSignature() {
		return new OpenPgpDetachedSignatureGenerator(implementation, policy);
	}

	/*
	 * Decrypt and/or verify an OpenPGP message.
	 *
	 * @return message processor
	 */
	public virtual OpenPgpMessageProcessor DecryptAndOrVerifyMessage() {
		return new OpenPgpMessageProcessor(implementation, policy);
	}

	/*
	 * Verify detached signatures over some data.
	 *
	 * @return signature processor
	 */
	public virtual OpenPgpDetachedSignatureProcessor VerifyDetachedSignature() {
		return new OpenPgpDetachedSignatureProcessor(implementation, policy);
	}

	public virtual OpenPgpKeyEditor EditKey(OpenPgpKey key) {
		return EditKey(key, (char[])(null));
	}

	internal sealed class IKeyPassphraseProvider_1 : IKeyPassphraseProvider {
		internal IKeyPassphraseProvider_1(OpenPgpApi outer_, char[] val_primaryKeyPassphrase) {
			this.outer_ = outer_;
			this.val_primaryKeyPassphrase = val_primaryKeyPassphrase;
		}

		public char[] GetKeyPassword(OpenPgpKey.OpenPgpSecretKey key) {
			return val_primaryKeyPassphrase;
		}

		internal readonly char[] val_primaryKeyPassphrase;

		internal readonly OpenPgpApi outer_;
	}

	public virtual OpenPgpKeyEditor EditKey(OpenPgpKey key, char[] primaryKeyPassphrase) {
		return new OpenPgpKeyEditor(key, new IKeyPassphraseProvider_1(this, primaryKeyPassphrase), implementation, policy);
	}

	/*
	 * Modify an {@link OpenPGPKey}.
	 *
	 * @param key OpenPGP key
	 * @return key editor
	 */
	public virtual OpenPgpKeyEditor EditKey(OpenPgpKey key, IKeyPassphraseProvider primaryKeyPassphraseProvider) {
		return new OpenPgpKeyEditor(key, primaryKeyPassphraseProvider, implementation, policy);
	}

	/*
	 * Return the underlying {@link OpenPGPImplementation} of this API handle.
	 *
	 * @return OpenPGP implementation
	 */
	public virtual OpenPgpImplementation GetImplementation() {
		return implementation;
	}
}
