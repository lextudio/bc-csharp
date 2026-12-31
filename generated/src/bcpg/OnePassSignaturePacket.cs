namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Streams = Org.BouncyCastle.Utilities.IO.Streams;

/// <summary>
/// One-Pass-Signature packet.
/// OPS packets are used to enable verification of signed messages in one-pass by providing necessary metadata
/// about the signed data up front, so the consumer can start processing the signed data without needing
/// to process the signature packet at the end of the data stream first.
///
/// There are two versions of this packet currently defined.
/// Version 3 OPS packets are used with <see cref="SignaturePacket">SignaturePackets</see> of version 3 and 4.
/// Version 6 OPS packets are used with <see cref="SignaturePacket">SignaturePackets</see> of version 6.
/// It is not clear to me, which version of the OPS packet is intended to be used with version 5 signatures.
/// </summary>
/// <seealso href="https://www.rfc-editor.org/rfc/rfc4880.html#section-5.4"/>
/// <seealso href="https://www.rfc-editor.org/rfc/rfc9580.html#name-one-pass-signature-packet-t"/>
/// <seealso href="https://www.ietf.org/archive/id/draft-koch-librepgp-00.html#section-5.4"/>
public partial class OnePassSignaturePacket : ContainedPacket {
	public const int Version3 = 3;

	public const int Version6 = 6;

	private readonly int version;

	private readonly int sigType;

	private readonly int hashAlgorithm;

	private readonly int keyAlgorithm;

	private readonly long keyID;

	private readonly byte[] fingerprint;

	private readonly byte[] salt;

	private readonly int isContaining;

	/// <summary>Parse a <see cref="OnePassSignaturePacket"/> from an OpenPGP packet input stream.</summary>
	/// <param name="in">OpenPGP packet input stream</param>
	/// <remarks>
	/// Throws <c>IOException</c> when the end of stream is prematurely reached, or when the packet is malformed
	/// </remarks>
	internal OnePassSignaturePacket(BcpgInputStream @in) : this(@in, false) {
	}

	internal OnePassSignaturePacket(BcpgInputStream @in, bool newPacketFormat) : base(IPacketTags.OnePassSignature, newPacketFormat) {
		version = @in.Read();
		sigType = @in.Read();
		hashAlgorithm = @in.Read();
		keyAlgorithm = @in.Read();
		if (version == Version3) {
			keyID = StreamUtilities.ReadKeyID(@in);
			fingerprint = null;
			salt = null;
		}
		else if (version == Version6) {
			int saltLen = @in.Read();
			if (saltLen < 0) {
				throw new System.IO.IOException("Version 6 OPS packet has invalid salt length.");
			}
			salt = new byte[saltLen];
			@in.ReadFully(salt);
			fingerprint = new byte[32];
			@in.ReadFully(fingerprint);
			keyID = FingerprintUtilities.KeyIDFromV6Fingerprint(fingerprint);
		}
		else {
			Streams.Drain(@in);
			throw new UnsupportedPacketVersionException("Unsupported OnePassSignature packet version encountered: " + version);
		}
		isContaining = @in.Read();
	}

	/// <summary>
	/// Create a version 3 <see cref="OnePassSignaturePacket"/>.
	/// Version 3 OPS packets are used with version 3 and version 4 <see cref="SignaturePacket">SignaturePackets</see>.
	///
	/// To create an OPS packet for use with a version 6 <see cref="SignaturePacket"/>,
	/// see <see cref="OnePassSignaturePacket"/>.
	/// </summary>
	/// <param name="sigType">signature type</param>
	/// <param name="hashAlgorithm">hash algorithm tag</param>
	/// <param name="keyAlgorithm">public key algorithm tag</param>
	/// <param name="keyID">id of the signing key</param>
	/// <param name="isNested">
	/// if false, there is another OPS packet after this one, which applies to the same data.
	///                 it true, the corresponding signature is calculated also over succeeding additional OPS packets.
	/// </param>
	public OnePassSignaturePacket(int sigType, global::Org.BouncyCastle.Bcpg.HashAlgorithmTag hashAlgorithm, global::Org.BouncyCastle.Bcpg.PublicKeyAlgorithmTag keyAlgorithm, long keyID, bool isNested) : base(IPacketTags.OnePassSignature) {
		int hashAlgorithm_ = ((int)hashAlgorithm);
		int keyAlgorithm_ = ((int)keyAlgorithm);
		this.version = Version3;
		this.sigType = sigType;
		this.hashAlgorithm = hashAlgorithm_;
		this.keyAlgorithm = keyAlgorithm_;
		this.keyID = keyID;
		this.fingerprint = null;
		this.salt = null;
		this.isContaining = (isNested) ? 0 : 1;
	}

	/// <summary>Create a version 6 <see cref="OnePassSignaturePacket"/>.</summary>
	/// <param name="sigType">signature type</param>
	/// <param name="hashAlgorithm">hash algorithm tag</param>
	/// <param name="keyAlgorithm">public key algorithm tag</param>
	/// <param name="salt">random salt. The length of this array depends on the hash algorithm in use.</param>
	/// <param name="fingerprint">32 octet fingerprint of the (v6) signing key</param>
	/// <param name="isNested">
	/// if false, there is another OPS packet after this one, which applies to the same data.
	///                 it true, the corresponding signature is calculated also over succeeding additional OPS packets.
	/// </param>
	/// <remarks>
	/// Version 6 packets are emitted using the new (OpenPGP) packet format, not the Legacy format:
	/// RFC 9580 sec. 4.2 says the Legacy packet format "SHOULD NOT be used to generate new data", and
	/// v6 artefacts are new data by definition. Emitting a v6 OPS packet with a Legacy header breaks
	/// interoperability with strict RFC 9580 consumers (PGPainless issue #33). This mirrors the v6
	/// <see cref="SignaturePacket"/> constructor, which likewise defaults to the new packet format. A caller
	/// that genuinely needs a Legacy header can still force it by encoding through a
	/// <see cref="BcpgOutputStream"/> opened with <see cref="PacketFormat.Legacy"/>.
	/// </remarks>
	public OnePassSignaturePacket(int sigType, int hashAlgorithm, int keyAlgorithm, byte[] salt, byte[] fingerprint, bool isNested) : base(IPacketTags.OnePassSignature, true) {
		this.version = Version6;
		this.sigType = sigType;
		this.hashAlgorithm = hashAlgorithm;
		this.keyAlgorithm = keyAlgorithm;
		this.salt = salt;
		this.fingerprint = fingerprint;
		this.isContaining = (isNested) ? 0 : 1;
		keyID = FingerprintUtilities.KeyIDFromV6Fingerprint(fingerprint);
	}

	/// <summary>Return the packet version.</summary>
	/// <value>version</value>
	public virtual int Version {
		get {
			return version;
		}
	}

	/// <summary>Return the signature type.</summary>
	/// <returns>the signature type</returns>
	public virtual int SignatureType {
		get {
			return sigType;
		}
	}

	/// <summary>Return the ID of the public key encryption algorithm.</summary>
	/// <returns>public key algorithm tag</returns>
	public virtual global::Org.BouncyCastle.Bcpg.PublicKeyAlgorithmTag KeyAlgorithm {
		get {
			return (global::Org.BouncyCastle.Bcpg.PublicKeyAlgorithmTag)(keyAlgorithm);
		}
	}

	/// <summary>Return the algorithm ID of the hash algorithm.</summary>
	/// <returns>hash algorithm tag</returns>
	public virtual global::Org.BouncyCastle.Bcpg.HashAlgorithmTag HashAlgorithm {
		get {
			return (global::Org.BouncyCastle.Bcpg.HashAlgorithmTag)(hashAlgorithm);
		}
	}

	/// <summary>Return the key-id of the signing key.</summary>
	/// <returns>key id</returns>
	public virtual long KeyId {
		get {
			return keyID;
		}
	}

	/// <summary>
	/// Return the version 6 fingerprint of the issuer.
	/// Only for version 6 packets.
	/// </summary>
	/// <value>32 bytes issuer fingerprint</value>
	public virtual byte[] Fingerprint {
		get {
			return Arrays.Clone(fingerprint);
		}
	}

	/// <summary>
	/// Return the salt used in the signature.
	/// Only for version 6 packets.
	/// </summary>
	/// <value>salt</value>
	public virtual byte[] Salt {
		get {
			return Arrays.Clone(salt);
		}
	}

	/// <summary>
	/// Return true, if the signature contains any signatures that follow.
	/// A bracketing OPS is followed by additional OPS packets and is calculated over all the data between itself
	/// and its corresponding signature (it is an attestation for encapsulated signatures).
	/// </summary>
	/// <value>true if encapsulating, false otherwise</value>
	public virtual bool IsContaining {
		get {
			return isContaining == 1;
		}
	}

	/// <summary>Encode the contents of this packet into the given packet output stream.</summary>
	/// <param name="out">OpenPGP packet output stream</param>
	public override void Encode(BcpgOutputStream @out) {
		ByteArrayOutputStream bOut = new ByteArrayOutputStream();
		BcpgOutputStream pOut = new BcpgOutputStream(bOut);
		pOut.Write(version);
		pOut.Write(sigType);
		pOut.Write(hashAlgorithm);
		pOut.Write(keyAlgorithm);
		if (version == Version3) {
			StreamUtilities.WriteKeyID(pOut, keyID);
		}
		else if (version == Version6) {
			pOut.Write(salt.Length);
			pOut.Write(salt);
			pOut.Write(fingerprint);
		}
		pOut.Write(isContaining);
		pOut.Close();
		@out.WritePacket(HasNewPacketFormat, IPacketTags.OnePassSignature, bOut.ToByteArray());
	}
}
