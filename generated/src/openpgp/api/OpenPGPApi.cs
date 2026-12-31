namespace Org.BouncyCastle.Bcpg.OpenPgp.Api;

using Org.BouncyCastle.Sharpen;
using PgpException = Org.BouncyCastle.Bcpg.OpenPgp.PgpException;
using PublicKeyPacket = Org.BouncyCastle.Bcpg.PublicKeyPacket;

/// <summary>Main entry to the high level OpenPGP API.</summary>
public abstract partial class OpenPgpApi {
	private readonly OpenPgpImplementation implementation;

	private readonly IOpenPgpPolicy policy;

	/// <summary>
	/// Instantiate an <see cref="OpenPgpApi"/> based on the given <see cref="OpenPgpImplementation"/>.
	/// </summary>
	/// <param name="implementation">OpenPGP implementation</param>
	public OpenPgpApi(OpenPgpImplementation implementation) : this(implementation, implementation.Policy()) {
	}

	/// <summary>
	/// Instantiate an <see cref="OpenPgpApi"/> object, passing in an <see cref="OpenPgpImplementation"/> and custom
	/// <see cref="IOpenPgpPolicy"/>.
	/// </summary>
	/// <param name="implementation">OpenPGP implementation</param>
	/// <param name="policy">algorithm policy</param>
	public OpenPgpApi(OpenPgpImplementation implementation, IOpenPgpPolicy policy) {
		this.implementation = implementation;
		this.policy = policy;
	}

	/// <summary>
	/// Return an <see cref="OpenPgpKeyReader"/> which can be used to parse binary or ASCII armored
	/// <see cref="OpenPgpKey">OpenPGPKeys</see> or <see cref="OpenPgpCertificate">OpenPGPCertificates</see>.
	/// </summary>
	/// <returns>key reader</returns>
	public virtual OpenPgpKeyReader ReadKeyOrCertificate() {
		return new OpenPgpKeyReader(implementation, policy);
	}

	/// <summary>
	/// Return an <see cref="OpenPgpKeyGenerator"/> which can be used to generate <see cref="OpenPgpKey">OpenPGPKeys</see>.
	/// This method returns a generator for OpenPGP v6 keys as defined by rfc9580.
	/// </summary>
	/// <returns>key generator</returns>
	/// <exception cref="PgpException">if the key generator cannot be set up</exception>
	public virtual OpenPgpKeyGenerator GenerateKey() {
		return GenerateKey(PublicKeyPacket.Version6);
	}

	/// <summary>
	/// Return an <see cref="OpenPgpKeyGenerator"/> which can be used to generate <see cref="OpenPgpKey">OpenPGPKeys</see>
	/// of the given key version.
	/// Valid version numbers are:
	/// </summary>
	/// <param name="version">key version number</param>
	/// <returns>key generator</returns>
	/// <exception cref="PgpException">if the key generator cannot be set up</exception>
	/// <remarks>
	/// <list type="bullet">
	///     <item><description><see cref="PublicKeyPacket.Version4"/> (rfc4880)</description></item>
	///     <item><description><see cref="PublicKeyPacket.Version6"/> (rfc9580)</description></item>
	///     <item><description><see cref="PublicKeyPacket.LibrePgp5"/> (LibrePGP; experimental)</description></item>
	/// </list>
	/// </remarks>
	public abstract OpenPgpKeyGenerator GenerateKey(int version);

	/// <summary>
	/// Return an <see cref="OpenPgpKeyGenerator"/> which can be used to generate <see cref="OpenPgpKey">OpenPGPKeys</see>.
	/// The key and signatures will have a creation time of the passed creationTime.
	/// This method returns a generator for OpenPGP v6 keys as defined by rfc9580.
	/// </summary>
	/// <param name="creationTime">key + signature creation time</param>
	/// <returns>key generator</returns>
	/// <exception cref="PgpException">if the key generator cannot be set up</exception>
	public virtual OpenPgpKeyGenerator GenerateKey(Date creationTime) {
		return GenerateKey(PublicKeyPacket.Version6, creationTime);
	}

	/// <summary>
	/// Return an <see cref="OpenPgpKeyGenerator"/> which can be used to generate <see cref="OpenPgpKey">OpenPGPKeys</see>
	/// of the given key version.
	/// The key and signatures will have a creation time of the passed creationTime.
	/// Valid version numbers are:
	/// </summary>
	/// <param name="version">key version number</param>
	/// <param name="creationTime">key + signatures creation time</param>
	/// <returns>key generator</returns>
	/// <exception cref="PgpException">if the key generator cannot be set up</exception>
	/// <remarks>
	/// <list type="bullet">
	///     <item><description><see cref="PublicKeyPacket.Version4"/> (rfc4880)</description></item>
	///     <item><description><see cref="PublicKeyPacket.Version6"/> (rfc9580)</description></item>
	///     <item><description><see cref="PublicKeyPacket.LibrePgp5"/> (LibrePGP; experimental)</description></item>
	/// </list>
	/// </remarks>
	public abstract OpenPgpKeyGenerator GenerateKey(int version, Date creationTime);

	/// <summary>
	/// Return an <see cref="OpenPgpKeyGenerator"/> which can be used to generate <see cref="OpenPgpKey">OpenPGPKeys</see>.
	/// The key and signatures will have a creation time of the passed creationTime.
	/// If aeadProtection is true, the key will use AEAD+Argon2 to protect the secret key material,
	/// otherwise it will use salted+iterated CFB mode.
	/// This method returns a generator for OpenPGP v6 keys as defined by rfc9580.
	/// </summary>
	/// <param name="creationTime">key + signature creation time</param>
	/// <param name="aeadProtection">whether to use AEAD or CFB protection</param>
	/// <returns>key generator</returns>
	/// <exception cref="PgpException">if the key generator cannot be set up</exception>
	public virtual OpenPgpKeyGenerator GenerateKey(Date creationTime, bool aeadProtection) {
		return GenerateKey(PublicKeyPacket.Version6, creationTime, aeadProtection);
	}

	/// <summary>
	/// Return an <see cref="OpenPgpKeyGenerator"/> which can be used to generate <see cref="OpenPgpKey">OpenPGPKeys</see>
	/// of the given key version.
	/// The key and signatures will have a creation time of the passed creationTime.
	/// If aeadProtection is true, the key will use AEAD+Argon2 to protect the secret key material,
	/// otherwise it will use salted+iterated CFB mode.
	/// Valid version numbers are:
	/// </summary>
	/// <param name="creationTime">key + signature creation time</param>
	/// <param name="aeadProtection">whether to use AEAD or CFB protection</param>
	/// <returns>key generator</returns>
	/// <exception cref="PgpException">if the key generator cannot be set up</exception>
	/// <remarks>
	/// <list type="bullet">
	///     <item><description><see cref="PublicKeyPacket.Version4"/> (rfc4880)</description></item>
	///     <item><description><see cref="PublicKeyPacket.Version6"/> (rfc9580)</description></item>
	///     <item><description><see cref="PublicKeyPacket.LibrePgp5"/> (LibrePGP; experimental)</description></item>
	/// </list>
	/// </remarks>
	public abstract OpenPgpKeyGenerator GenerateKey(int version, Date creationTime, bool aeadProtection);

	/// <summary>Create an inline-signed and/or encrypted OpenPGP message.</summary>
	/// <returns>message generator</returns>
	public virtual OpenPgpMessageGenerator SignAndOrEncryptMessage() {
		return new OpenPgpMessageGenerator(implementation, policy);
	}

	/// <summary>Create one or more detached signatures over some data.</summary>
	/// <returns>signature generator</returns>
	public virtual OpenPgpDetachedSignatureGenerator CreateDetachedSignature() {
		return new OpenPgpDetachedSignatureGenerator(implementation, policy);
	}

	/// <summary>Decrypt and/or verify an OpenPGP message.</summary>
	/// <returns>message processor</returns>
	public virtual OpenPgpMessageProcessor DecryptAndOrVerifyMessage() {
		return new OpenPgpMessageProcessor(implementation, policy);
	}

	/// <summary>Verify detached signatures over some data.</summary>
	/// <returns>signature processor</returns>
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

	/// <summary>Modify an <see cref="OpenPgpKey"/>.</summary>
	/// <param name="key">OpenPGP key</param>
	/// <returns>key editor</returns>
	public virtual OpenPgpKeyEditor EditKey(OpenPgpKey key, IKeyPassphraseProvider primaryKeyPassphraseProvider) {
		return new OpenPgpKeyEditor(key, primaryKeyPassphraseProvider, implementation, policy);
	}

	/// <summary>Return the underlying <see cref="OpenPgpImplementation"/> of this API handle.</summary>
	/// <value>OpenPGP implementation</value>
	public virtual OpenPgpImplementation Implementation {
		get {
			return implementation;
		}
	}
}
