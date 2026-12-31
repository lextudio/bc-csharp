namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;
using BcpgOutputStream = Org.BouncyCastle.Bcpg.BcpgOutputStream;
using EmbeddedSignature = Org.BouncyCastle.Bcpg.Sig.EmbeddedSignature;
using Exportable = Org.BouncyCastle.Bcpg.Sig.Exportable;
using Features = Org.BouncyCastle.Bcpg.Sig.Features;
using IAeadAlgorithmTags = Org.BouncyCastle.Bcpg.IAeadAlgorithmTags;
using ICompressionAlgorithmTags = Org.BouncyCastle.Bcpg.ICompressionAlgorithmTags;
using IHashAlgorithmTags = Org.BouncyCastle.Bcpg.IHashAlgorithmTags;
using IRevocationKeyTags = Org.BouncyCastle.Bcpg.Sig.IRevocationKeyTags;
using IRevocationReasonTags = Org.BouncyCastle.Bcpg.Sig.IRevocationReasonTags;
using ISignatureSubpacketTags = Org.BouncyCastle.Bcpg.ISignatureSubpacketTags;
using ISymmetricKeyAlgorithmTags = Org.BouncyCastle.Bcpg.ISymmetricKeyAlgorithmTags;
using IntendedRecipientFingerprint = Org.BouncyCastle.Bcpg.Sig.IntendedRecipientFingerprint;
using IssuerFingerprint = Org.BouncyCastle.Bcpg.Sig.IssuerFingerprint;
using IssuerKeyId = Org.BouncyCastle.Bcpg.Sig.IssuerKeyId;
using KeyExpirationTime = Org.BouncyCastle.Bcpg.Sig.KeyExpirationTime;
using KeyFlags = Org.BouncyCastle.Bcpg.Sig.KeyFlags;
using LibrePgpPreferredEncryptionModes = Org.BouncyCastle.Bcpg.Sig.LibrePgpPreferredEncryptionModes;
using NotationData = Org.BouncyCastle.Bcpg.Sig.NotationData;
using PacketFormat = Org.BouncyCastle.Bcpg.PacketFormat;
using PolicyUri = Org.BouncyCastle.Bcpg.Sig.PolicyUri;
using PreferredAeadCiphersuites = Org.BouncyCastle.Bcpg.Sig.PreferredAeadCiphersuites;
using PreferredAlgorithms = Org.BouncyCastle.Bcpg.Sig.PreferredAlgorithms;
using PreferredKeyServer = Org.BouncyCastle.Bcpg.Sig.PreferredKeyServer;
using PrimaryUserId = Org.BouncyCastle.Bcpg.Sig.PrimaryUserId;
using RegularExpression = Org.BouncyCastle.Bcpg.Sig.RegularExpression;
using Revocable = Org.BouncyCastle.Bcpg.Sig.Revocable;
using RevocationKey = Org.BouncyCastle.Bcpg.RevocationKey;
using RevocationReason = Org.BouncyCastle.Bcpg.RevocationReason;
using SignatureCreationTime = Org.BouncyCastle.Bcpg.Sig.SignatureCreationTime;
using SignatureExpirationTime = Org.BouncyCastle.Bcpg.Sig.SignatureExpirationTime;
using SignatureSubpacket = Org.BouncyCastle.Bcpg.SignatureSubpacket;
using SignatureTarget = Org.BouncyCastle.Bcpg.Sig.SignatureTarget;
using SignerUserId = Org.BouncyCastle.Bcpg.Sig.SignerUserId;
using TrustSignature = Org.BouncyCastle.Bcpg.Sig.TrustSignature;

/// <summary>Generator for signature subpackets.</summary>
public partial class PgpSignatureSubpacketGenerator {
	internal List<SignatureSubpacket> packets = new ArrayList<SignatureSubpacket>();

	/// <summary>Base constructor, creates an empty generator.</summary>
	public PgpSignatureSubpacketGenerator() {
	}

	/// <summary>Constructor for pre-initialising the generator from an existing one.</summary>
	/// <param name="sigSubV">an initial set of subpackets.</param>
	public PgpSignatureSubpacketGenerator(PgpSignatureSubpacketVector sigSubV) {
		if (sigSubV != null) {
			packets.AddAll(Arrays.AsList<SignatureSubpacket>(sigSubV.packets));
		}
	}

	/// <summary>Specify, whether or not the signature is revocable.</summary>
	/// <param name="isCritical">true if should be treated as critical, false otherwise.</param>
	/// <param name="isRevocable">true if the signature should be revocable, false otherwise.</param>
	public virtual void SetRevocable(bool isCritical, bool isRevocable) {
		RemovePacketsOfType(ISignatureSubpacketTags.Revocable);
		packets.Add(new Revocable(isCritical, isRevocable));
	}

	/// <summary>
	/// Specify, whether the signature should be marked as exportable.
	/// If this subpacket is missing, the signature is treated as being exportable.
	/// The subpacket is marked as critical, as is required (for non-exportable signatures) by the spec.
	/// </summary>
	/// <param name="isExportable">true if the signature should be exportable, false otherwise.</param>
	public virtual void SetExportable(bool isExportable) {
		SetExportable(true, isExportable);
	}

	/// <summary>
	/// Specify, whether or not the signature should be marked as exportable.
	/// If this subpacket is missing, the signature is treated as being exportable.
	/// </summary>
	/// <param name="isCritical">true if should be treated as critical, false otherwise.</param>
	/// <param name="isExportable">true if the signature should be exportable, false otherwise.</param>
	public virtual void SetExportable(bool isCritical, bool isExportable) {
		RemovePacketsOfType(ISignatureSubpacketTags.Exportable);
		packets.Add(new Exportable(isCritical, isExportable));
	}

	/// <summary>Specify the set of features of the key.</summary>
	/// <param name="isCritical">true if should be treated as critical, false otherwise.</param>
	/// <param name="feature">features bitmap</param>
	public virtual void SetFeature(bool isCritical, byte feature) {
		RemovePacketsOfType(ISignatureSubpacketTags.Features);
		packets.Add(new Features(isCritical, feature));
	}

	/// <summary>
	/// Add a TrustSignature packet to the signature. The values for depth and trust are
	/// largely installation dependent but there are some guidelines in RFC 4880 -
	/// 5.2.3.13.
	/// </summary>
	/// <param name="isCritical">true if the packet is critical.</param>
	/// <param name="depth">depth level.</param>
	/// <param name="trustAmount">trust amount.</param>
	public virtual void SetTrust(bool isCritical, int depth, int trustAmount) {
		RemovePacketsOfType(ISignatureSubpacketTags.TrustSig);
		packets.Add(new TrustSignature(isCritical, depth, trustAmount));
	}

	/// <summary>
	/// Set the number of seconds a key is valid for after the time of its creation. A
	/// value of zero means the key never expires.
	/// The subpacket will be marked as critical, as is recommended by the spec.
	/// </summary>
	/// <param name="seconds">seconds from key creation to expiration</param>
	public virtual void SetKeyExpirationTime(long seconds) {
		SetKeyExpirationTime(true, seconds);
	}

	/// <summary>
	/// Set the number of seconds a key is valid for after the time of its creation. A
	/// value of zero means the key never expires.
	/// </summary>
	/// <param name="isCritical">true if should be treated as critical, false otherwise.</param>
	public virtual void SetKeyExpirationTime(bool isCritical, long seconds) {
		RemovePacketsOfType(ISignatureSubpacketTags.KeyExpireTime);
		packets.Add(new KeyExpirationTime(isCritical, seconds));
	}

	/// <summary>
	/// Set the number of seconds a signature is valid for after the time of its creation.
	/// A value of zero means the signature never expires.
	/// The subpacket will be marked as critical, as is recommended by the spec.
	/// .
	/// </summary>
	/// <param name="seconds">seconds from signature creation to expiration</param>
	public virtual void SetSignatureExpirationTime(long seconds) {
		SetSignatureExpirationTime(true, seconds);
	}

	/// <summary>
	/// Set the number of seconds a signature is valid for after the time of its creation.
	/// A value of zero means the signature never expires.
	/// </summary>
	/// <param name="isCritical">true if should be treated as critical, false otherwise.</param>
	public virtual void SetSignatureExpirationTime(bool isCritical, long seconds) {
		RemovePacketsOfType(ISignatureSubpacketTags.ExpireTime);
		packets.Add(new SignatureExpirationTime(isCritical, seconds));
	}

	/// <summary>
	/// Set the creation time for the signature.
	/// The subpacket will be marked as critical, as is recommended by the spec.
	/// </summary>
	/// <param name="date">date</param>
	/// <remarks>
	/// Note: this overrides the generation of a creation time when the signature is
	/// generated.
	/// </remarks>
	public virtual void SetSignatureCreationTime(Date date) {
		SetSignatureCreationTime(true, Org.BouncyCastle.Sharpen.NetTypes.ToDateTime(date));
	}

	/// <summary>Set the creation time for the signature.</summary>
	/// <remarks>
	/// Note: this overrides the generation of a creation time when the signature is
	/// generated.
	/// </remarks>
	public virtual void SetSignatureCreationTime(bool isCritical, System.DateTime date) {
		Date date_ = Org.BouncyCastle.Sharpen.NetTypes.ToDate(date);
		RemovePacketsOfType(ISignatureSubpacketTags.CreationTime);
		packets.Add(new SignatureCreationTime(isCritical, Org.BouncyCastle.Sharpen.NetTypes.ToDateTime(date_)));
	}

	/// <summary>
	/// Specify the preferred hash algorithms of the key.
	/// See <see cref="IHashAlgorithmTags"/>.
	/// </summary>
	/// <param name="isCritical">true if should be treated as critical, false otherwise.</param>
	/// <param name="algorithms">array of algorithms in descending preference</param>
	public virtual void SetPreferredHashAlgorithms(bool isCritical, int[] algorithms) {
		RemovePacketsOfType(ISignatureSubpacketTags.PreferredHashAlgs);
		packets.Add(new PreferredAlgorithms((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.PreferredHashAlgs), isCritical, algorithms));
	}

	/// <summary>
	/// Specify the preferred symmetric encryption algorithms of the key.
	/// See <see cref="ISymmetricKeyAlgorithmTags"/>.
	/// </summary>
	/// <param name="isCritical">true if should be treated as critical, false otherwise.</param>
	/// <param name="algorithms">array of algorithms in descending preference</param>
	public virtual void SetPreferredSymmetricAlgorithms(bool isCritical, int[] algorithms) {
		RemovePacketsOfType(ISignatureSubpacketTags.PreferredSymAlgs);
		packets.Add(new PreferredAlgorithms((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.PreferredSymAlgs), isCritical, algorithms));
	}

	/// <summary>
	/// Specify the preferred compression algorithms of this key.
	/// See <see cref="ICompressionAlgorithmTags"/>.
	/// </summary>
	/// <param name="isCritical">true if should be treated as critical, false otherwise.</param>
	/// <param name="algorithms">array of algorithms in descending preference</param>
	public virtual void SetPreferredCompressionAlgorithms(bool isCritical, int[] algorithms) {
		RemovePacketsOfType(ISignatureSubpacketTags.PreferredCompAlgs);
		packets.Add(new PreferredAlgorithms((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.PreferredCompAlgs), isCritical, algorithms));
	}

	/// <summary>
	/// This method is BROKEN!
	/// Specify the preferred AEAD algorithms of this key.
	/// </summary>
	/// <param name="isCritical">true if should be treated as critical, false otherwise.</param>
	/// <param name="algorithms">array of algorithms in descending preference</param>
	/// <remarks>
	/// Deprecated. use <see cref="PgpSignatureSubpacketGenerator.SetPreferredAEADCiphersuites"/>
	/// or <see cref="PgpSignatureSubpacketGenerator.SetPreferredLibrePgpEncryptionModes"/> instead.
	/// </remarks>
	public virtual void SetPreferredAeadAlgorithms(bool isCritical, int[] algorithms) {
		RemovePacketsOfType(ISignatureSubpacketTags.PreferredAeadAlgorithms);
		packets.Add(new PreferredAlgorithms((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.PreferredAeadAlgorithms), isCritical, algorithms));
	}

	/// <summary>Specify the preferred OpenPGP AEAD ciphersuites of this key.</summary>
	/// <param name="isCritical">true, if this packet should be treated as critical, false otherwise.</param>
	/// <param name="algorithms">array of algorithms in descending preference</param>
	/// <seealso href="https://www.rfc-editor.org/rfc/rfc9580.html#name-preferred-aead-ciphersuites"/>
	public virtual void SetPreferredAEADCiphersuites(bool isCritical, PreferredAeadCiphersuites.Combination[] algorithms) {
		RemovePacketsOfType(ISignatureSubpacketTags.PreferredAeadAlgorithms);
		packets.Add(new PreferredAeadCiphersuites(isCritical, algorithms));
	}

	/// <summary>Specify the preferred OpenPGP AEAD ciphersuites of this key.</summary>
	/// <param name="builder">builder to build the ciphersuites packet from</param>
	/// <seealso href="https://www.rfc-editor.org/rfc/rfc9580.html#name-preferred-aead-ciphersuites"/>
	public virtual void SetPreferredAEADCiphersuites(PreferredAeadCiphersuites.Builder builder) {
		RemovePacketsOfType(ISignatureSubpacketTags.PreferredAeadAlgorithms);
		packets.Add(builder.Build());
	}

	/// <summary>
	/// Set the preferred encryption modes for LibrePGP keys.
	/// Note: LibrePGP is not OpenPGP. An application strictly compliant to only the OpenPGP standard will not
	/// know how to handle LibrePGP encryption modes.
	/// The LibrePGP spec states that this subpacket shall be ignored and the application shall instead assume
	/// <see cref="IAeadAlgorithmTags.Ocb"/>.
	/// </summary>
	/// <param name="isCritical">whether the packet is critical</param>
	/// <param name="algorithms">list of algorithms</param>
	/// <seealso href="https://www.ietf.org/archive/id/draft-koch-librepgp-01.html#name-preferred-encryption-modes"/>
	/// <seealso cref="IAeadAlgorithmTags"/>
	/// <remarks>Deprecated. the use of this subpacket is deprecated in LibrePGP</remarks>
	public virtual void SetPreferredLibrePgpEncryptionModes(bool isCritical, int[] algorithms) {
		RemovePacketsOfType(ISignatureSubpacketTags.LibrepgpPreferredEncryptionModes);
		packets.Add(new LibrePgpPreferredEncryptionModes(isCritical, algorithms));
	}

	/// <summary>
	/// Specify the preferred key server for the signed user-id / key.
	/// Note, that the key server might also be a http/ftp etc. URI pointing to the key itself.
	/// </summary>
	/// <param name="isCritical">true if the subpacket should be treated as critical</param>
	/// <param name="uri">key server URI</param>
	/// <remarks>Deprecated. use <see cref="PgpSignatureSubpacketGenerator.AddPreferredKeyServer"/> instead.</remarks>
	public virtual void SetPreferredKeyServer(bool isCritical, string uri) {
		AddPreferredKeyServer(isCritical, uri);
	}

	/// <summary>
	/// Specify a preferred key server for the signed user-id / key.
	/// Note, that the key server might also be a http/ftp etc. URI pointing to the key itself.
	/// </summary>
	/// <param name="isCritical">true if the subpacket should be treated as critical</param>
	/// <param name="uri">key server URI</param>
	public virtual void AddPreferredKeyServer(bool isCritical, string uri) {
		packets.Add(new PreferredKeyServer(isCritical, uri));
	}

	public virtual void AddPolicyURI(bool isCritical, string policyUri) {
		packets.Add(new PolicyUri(isCritical, policyUri));
	}

	/// <summary>
	/// Set this keys key flags.
	/// See <see cref="IPgpKeyFlags"/>.
	/// The subpacket will be marked as critical, as is recommended by the spec.
	/// </summary>
	/// <param name="flags">flags</param>
	public virtual void SetKeyFlags(int flags) {
		SetKeyFlags(true, flags);
	}

	/// <summary>
	/// Set this keys key flags.
	/// See <see cref="IPgpKeyFlags"/>.
	/// </summary>
	/// <param name="isCritical">true if should be treated as critical, false otherwise.</param>
	/// <param name="flags">flags</param>
	public virtual void SetKeyFlags(bool isCritical, int flags) {
		RemovePacketsOfType(ISignatureSubpacketTags.KeyFlags);
		packets.Add(new KeyFlags(isCritical, flags));
	}

	/// <summary>Add a signer user-id to the signature.</summary>
	/// <param name="isCritical">true if should be treated as critical, false otherwise.</param>
	/// <param name="userID">signer user-id</param>
	/// <remarks>Deprecated. use <see cref="PgpSignatureSubpacketGenerator.AddSignerUserId"/> instead.</remarks>
	public virtual void SetSignerUserId(bool isCritical, string userID) {
		AddSignerUserId(isCritical, userID);
	}

	/// <summary>Add a signer user-id to the signature.</summary>
	/// <param name="isCritical">true if should be treated as critical, false otherwise.</param>
	/// <param name="userID">signer user-id</param>
	public virtual void AddSignerUserId(bool isCritical, string userID) {
		if (userID == null) {
			throw new System.ArgumentException("attempt to set null SignerUserID");
		}
		packets.Add(new SignerUserId(isCritical, userID));
	}

	/// <summary>Add a signer user-id to the signature.</summary>
	/// <param name="isCritical">true if should be treated as critical, false otherwise.</param>
	/// <param name="rawUserID">signer user-id</param>
	/// <remarks>Deprecated. use <see cref="PgpSignatureSubpacketGenerator.AddSignerUserId"/> instead.</remarks>
	public virtual void SetSignerUserId(bool isCritical, byte[] rawUserID) {
		AddSignerUserId(isCritical, rawUserID);
	}

	/// <summary>Add a signer user-id to the signature.</summary>
	/// <param name="isCritical">true if should be treated as critical, false otherwise.</param>
	/// <param name="rawUserID">signer user-id</param>
	public virtual void AddSignerUserId(bool isCritical, byte[] rawUserID) {
		if (rawUserID == null) {
			throw new System.ArgumentException("attempt to set null SignerUserID");
		}
		packets.Add(new SignerUserId(isCritical, false, rawUserID));
	}

	/// <summary>Add an embedded signature packet.</summary>
	/// <param name="isCritical">true if should be treated as critical, false otherwise.</param>
	/// <param name="pgpSignature">embedded signature</param>
	/// <remarks>
	/// <para>Throws <c>IOException</c> in case of an error</para><para>Deprecated. use <see cref="PgpSignatureSubpacketGenerator.AddEmbeddedSignature"/> instead.</para>
	/// </remarks>
	public virtual void SetEmbeddedSignature(bool isCritical, PgpSignature pgpSignature) {
		AddEmbeddedSignature(isCritical, pgpSignature);
	}

	/// <summary>Add an embedded signature packet.</summary>
	/// <param name="isCritical">true if should be treated as critical, false otherwise.</param>
	/// <param name="pgpSignature">embedded signature</param>
	/// <remarks>Throws <c>IOException</c> in case of an error</remarks>
	public virtual void AddEmbeddedSignature(bool isCritical, PgpSignature pgpSignature) {
		// Encode the signature forcing legacy packet format, such that we consistently cut off the proper amount
		// of header bytes
		ByteArrayOutputStream bOut = new ByteArrayOutputStream();
		BcpgOutputStream pOut = new BcpgOutputStream(bOut, PacketFormat.Legacy);
		pgpSignature.Encode(pOut);
		pOut.Close();
		byte[] sig = bOut.ToByteArray();
		byte[] data;
		// Cut off the header bytes
		if (sig.Length - 1 > 256) {
			data = new byte[sig.Length - 3];
		}
		else {
			data = new byte[sig.Length - 2];
		}
		JavaSystem.Arraycopy(sig, sig.Length - data.Length, data, 0, data.Length);
		packets.Add(new EmbeddedSignature(isCritical, false, data));
	}

	public virtual void SetPrimaryUserId(bool isCritical, bool isPrimaryUserID) {
		RemovePacketsOfType(ISignatureSubpacketTags.PrimaryUserId);
		packets.Add(new PrimaryUserId(isCritical, isPrimaryUserID));
	}

	/// <summary>Add a notation data packet to the signature.</summary>
	/// <param name="isCritical">true if should be treated as critical, false otherwise.</param>
	/// <param name="isHumanReadable">true if the notation is human-readable.</param>
	/// <param name="notationName">name of the notation key</param>
	/// <param name="notationValue">value of the notation</param>
	/// <remarks>Deprecated. use <see cref="PgpSignatureSubpacketGenerator.AddNotationData"/> instead.</remarks>
	public virtual void SetNotationData(bool isCritical, bool isHumanReadable, string notationName, string notationValue) {
		AddNotationData(isCritical, isHumanReadable, notationName, notationValue);
	}

	/// <summary>Add a notation data packet to the signature.</summary>
	/// <param name="isCritical">true if should be treated as critical, false otherwise.</param>
	/// <param name="isHumanReadable">true if the notation is human-readable.</param>
	/// <param name="notationName">name of the notation key.</param>
	/// <param name="notationValue">value of the notation.</param>
	public virtual void AddNotationData(bool isCritical, bool isHumanReadable, string notationName, string notationValue) {
		packets.Add(new NotationData(isCritical, isHumanReadable, notationName, notationValue));
	}

	/// <summary>
	/// Sets revocation reason sub packet.
	/// See <see cref="IRevocationReasonTags"/>.
	/// </summary>
	/// <param name="isCritical">true if should be treated as critical, false otherwise.</param>
	/// <param name="reason">reason code for the revocation</param>
	/// <param name="description">human readable description of the revocation reason</param>
	public virtual void SetRevocationReason(bool isCritical, byte reason, string description) {
		RemovePacketsOfType(ISignatureSubpacketTags.RevocationReason);
		packets.Add(new RevocationReason(isCritical, reason, description));
	}

	/// <summary>Adds a revocation key sub packet.</summary>
	/// <param name="isCritical">true if should be treated as critical, false otherwise.</param>
	/// <param name="keyAlgorithm">algorithm of the revocation key</param>
	/// <param name="fingerprint">fingerprint of the revocation key (v4 only)</param>
	/// <remarks>
	/// Deprecated. the revocation key mechanism is deprecated. Applications MUST NOT generate such a packet.
	/// </remarks>
	public virtual void SetRevocationKey(bool isCritical, global::Org.BouncyCastle.Bcpg.PublicKeyAlgorithmTag keyAlgorithm, byte[] fingerprint) {
		int keyAlgorithm_ = ((int)keyAlgorithm);
		AddRevocationKey(isCritical, (global::Org.BouncyCastle.Bcpg.PublicKeyAlgorithmTag)(keyAlgorithm_), fingerprint);
	}

	/// <summary>Adds a revocation key sub packet.</summary>
	/// <param name="isCritical">true if should be treated as critical, false otherwise.</param>
	/// <param name="keyAlgorithm">algorithm of the revocation key</param>
	/// <param name="fingerprint">fingerprint of the revocation key (v4 only)</param>
	/// <remarks>
	/// Deprecated. the revocation key mechanism is deprecated. Applications MUST NOT generate such a packet.
	/// </remarks>
	public virtual void AddRevocationKey(bool isCritical, global::Org.BouncyCastle.Bcpg.PublicKeyAlgorithmTag keyAlgorithm, byte[] fingerprint) {
		int keyAlgorithm_ = ((int)keyAlgorithm);
		packets.Add(new RevocationKey(isCritical, IRevocationKeyTags.ClassDefault, keyAlgorithm_, fingerprint));
	}

	/// <summary>Sets issuer key-id subpacket.</summary>
	/// <param name="isCritical">true if should be treated as critical, false otherwise.</param>
	/// <param name="keyID">id of the key that issued the signature</param>
	public virtual void SetIssuerKeyID(bool isCritical, long keyID) {
		RemovePacketsOfType(ISignatureSubpacketTags.IssuerKeyId);
		packets.Add(new IssuerKeyId(isCritical, keyID));
	}

	/// <summary>Sets the signature target sub packet.</summary>
	/// <param name="isCritical">true if should be treated as critical, false otherwise.</param>
	/// <param name="publicKeyAlgorithm">algorithm of the key that issued the signature that is being referred to.</param>
	/// <param name="hashAlgorithm">hash algorithm that was used to calculate the hash data.</param>
	/// <param name="hashData">hash of the signature that is being referred to.</param>
	public virtual void SetSignatureTarget(bool isCritical, int publicKeyAlgorithm, int hashAlgorithm, byte[] hashData) {
		RemovePacketsOfType(ISignatureSubpacketTags.SignatureTarget);
		packets.Add(new SignatureTarget(isCritical, publicKeyAlgorithm, hashAlgorithm, hashData));
	}

	/// <summary>Sets the signature issuer fingerprint for the signing key.</summary>
	/// <param name="isCritical">true if critical, false otherwise.</param>
	/// <param name="secretKey">the secret key used to generate the associated signature.</param>
	public virtual void SetIssuerFingerprint(bool isCritical, PgpSecretKey secretKey) {
		this.SetIssuerFingerprint(isCritical, secretKey.PublicKey);
	}

	/// <summary>Sets the signature issuer fingerprint for the signing key.</summary>
	/// <param name="isCritical">true if critical, false otherwise.</param>
	/// <param name="publicKey">the public key needed to verify the associated signature.</param>
	public virtual void SetIssuerFingerprint(bool isCritical, PgpPublicKey publicKey) {
		RemovePacketsOfType(ISignatureSubpacketTags.IssuerFingerprint);
		packets.Add(new IssuerFingerprint(isCritical, publicKey.Version, publicKey.Fingerprint));
	}

	/// <summary>
	/// Adds a intended recipient fingerprint for an encrypted payload the signature is associated with.
	/// </summary>
	/// <param name="isCritical">true if critical, false otherwise.</param>
	/// <param name="publicKey">the public key the encrypted payload was encrypted against.</param>
	/// <remarks>
	/// Deprecated. use <see cref="PgpSignatureSubpacketGenerator.AddIntendedRecipientFingerprint"/> instead.
	/// </remarks>
	public virtual void SetIntendedRecipientFingerprint(bool isCritical, PgpPublicKey publicKey) {
		AddIntendedRecipientFingerprint(isCritical, publicKey);
	}

	/// <summary>
	/// Adds a intended recipient fingerprint for an encrypted payload the signature is associated with.
	/// The subpacket will be marked as critical, as is recommended by the spec.
	/// </summary>
	/// <param name="publicKey">the public key the encrypted payload was encrypted against.</param>
	public virtual void AddIntendedRecipientFingerprint(PgpPublicKey publicKey) {
		// RFC9580 states, that the packet SHOULD be critical if generated in a v6 signature,
		//  but it doesn't harm to default to critical for any signature version
		AddIntendedRecipientFingerprint(true, publicKey);
	}

	/// <summary>
	/// Adds a intended recipient fingerprint for an encrypted payload the signature is associated with.
	/// </summary>
	/// <param name="isCritical">true if critical, false otherwise.</param>
	/// <param name="publicKey">the public key the encrypted payload was encrypted against.</param>
	public virtual void AddIntendedRecipientFingerprint(bool isCritical, PgpPublicKey publicKey) {
		packets.Add(new IntendedRecipientFingerprint(isCritical, publicKey.Version, publicKey.Fingerprint));
	}

	/// <summary>
	/// Add a custom subpacket.
	/// Miscellaneous subpackets are subpackets that Bouncycastle does not recognize or
	/// doesn't have first class support for.
	/// </summary>
	/// <param name="subpacket">subpacket</param>
	public virtual void AddCustomSubpacket(SignatureSubpacket subpacket) {
		packets.Add(subpacket);
	}

	/// <summary>Remove a previously set packet from the generator.</summary>
	/// <param name="packet">the signature subpacket to remove.</param>
	public virtual bool RemovePacket(SignatureSubpacket packet) {
		return packets.Remove(packet);
	}

	/// <summary>
	/// Remove all <see cref="SignatureSubpacket"/> objects of the given subpacketType from the underlying subpacket vector.
	/// </summary>
	/// <param name="subpacketType">type to remove</param>
	/// <returns>true if any packet was removed, false otherwise</returns>
	public virtual bool RemovePacketsOfType(int subpacketType) {
		bool remove = false;
		for (int i = packets.Size() - 1; i >= 0; i--) {
			if (((SignatureSubpacket)packets.Get(i)).GetType() == subpacketType) {
				packets.Remove(i);
				remove = true;
			}
		}
		return remove;
	}

	/// <summary>Return true if a particular subpacket type exists.</summary>
	/// <param name="type">type to look for.</param>
	/// <returns>true if present, false otherwise.</returns>
	public virtual bool HasSubpacket(global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag type) {
		int type_ = ((int)type);
		for (int i = 0; i != packets.Size(); i++) {
			if (((SignatureSubpacket)packets.Get(i)).GetType() == type_) {
				return true;
			}
		}
		return false;
	}

	/// <summary>
	/// Return all signature subpackets of the passed in type currently in
	/// the generator.
	/// </summary>
	/// <param name="type">subpacket type code</param>
	/// <returns>an array of zero or more matching subpackets.</returns>
	public virtual SignatureSubpacket[] GetSubpackets(global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag type) {
		int type_ = ((int)type);
		List<object> list = new ArrayList<object>();
		for (int i = 0; i != packets.Size(); i++) {
			if (((SignatureSubpacket)packets.Get(i)).GetType() == type_) {
				list.Add(packets.Get(i));
			}
		}
		return (SignatureSubpacket[])list.ToArray(new SignatureSubpacket[] {  });
	}

	public virtual PgpSignatureSubpacketVector Generate() {
		return new PgpSignatureSubpacketVector((SignatureSubpacket[])packets.ToArray<SignatureSubpacket>(new SignatureSubpacket[0]));
	}

	private bool Contains(int type) {
		for (int i = 0; i < packets.Size(); ++i) {
			if (((SignatureSubpacket)packets.Get(i)).GetType() == type) {
				return true;
			}
		}
		return false;
	}

	/// <summary>
	/// Adds a regular expression.
	/// The subpacket is marked as critical, as is recommended by the spec.
	/// </summary>
	/// <param name="regularExpression">the regular expression</param>
	public virtual void AddRegularExpression(string regularExpression) {
		AddRegularExpression(true, regularExpression);
	}

	/// <summary>Adds a regular expression.</summary>
	/// <param name="isCritical">true if should be treated as critical, false otherwise.</param>
	/// <param name="regularExpression">the regular expression</param>
	public virtual void AddRegularExpression(bool isCritical, string regularExpression) {
		if (regularExpression == null) {
			throw new System.ArgumentException("attempt to set null regular expression");
		}
		packets.Add(new RegularExpression(isCritical, regularExpression));
	}
}
