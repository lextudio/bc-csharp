namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Streams = Org.BouncyCastle.Utilities.IO.Streams;

/*
 * One-Pass-Signature packet.
 * OPS packets are used to enable verification of signed messages in one-pass by providing necessary metadata
 * about the signed data up front, so the consumer can start processing the signed data without needing
 * to process the signature packet at the end of the data stream first.
 * <b>
 * There are two versions of this packet currently defined.
 * Version 3 OPS packets are used with {@link SignaturePacket SignaturePackets} of version 3 and 4.
 * Version 6 OPS packets are used with {@link SignaturePacket SignaturePackets} of version 6.
 * It is not clear to me, which version of the OPS packet is intended to be used with version 5 signatures.
 *
 * @see <a href="https://www.rfc-editor.org/rfc/rfc4880.html#section-5.4">
 *     Definition of version 3 OPS packets in RFC4880</a>
 * @see <a href="https://www.rfc-editor.org/rfc/rfc9580.html#name-one-pass-signature-packet-t">
 *     Definition of version 3 and 6 OPS packets in RFC9580</a>
 * @see <a href="https://www.ietf.org/archive/id/draft-koch-librepgp-00.html#section-5.4">
 *     Definition of version 3 and 6 OPS packets in librepgp</a>
 */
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

	/*
	 * Parse a {@link OnePassSignaturePacket} from an OpenPGP packet input stream.
	 * @param in OpenPGP packet input stream
	 * @throws IOException when the end of stream is prematurely reached, or when the packet is malformed
	 */
	internal OnePassSignaturePacket(BcpgInputStream @in) : this(@in, false) {
	}

	internal OnePassSignaturePacket(BcpgInputStream @in, bool newPacketFormat) : base(IPacketTags.ONE_PASS_SIGNATURE, newPacketFormat) {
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

	/*
	 * Create a version 3 {@link OnePassSignaturePacket}.
	 * Version 3 OPS packets are used with version 3 and version 4 {@link SignaturePacket SignaturePackets}.
	 * <b>
	 * To create an OPS packet for use with a version 6 {@link SignaturePacket},
	 * see {@link OnePassSignaturePacket#OnePassSignaturePacket(int, int, int, byte[], byte[], boolean)}.
	 *
	 * @param sigType signature type
	 * @param hashAlgorithm hash algorithm tag
	 * @param keyAlgorithm public key algorithm tag
	 * @param keyID id of the signing key
	 * @param isNested if false, there is another OPS packet after this one, which applies to the same data.
	 *                 it true, the corresponding signature is calculated also over succeeding additional OPS packets.
	 */
	public OnePassSignaturePacket(int sigType, global::Org.BouncyCastle.Bcpg.HashAlgorithmTag hashAlgorithm, global::Org.BouncyCastle.Bcpg.PublicKeyAlgorithmTag keyAlgorithm, long keyID, bool isNested) : base(IPacketTags.ONE_PASS_SIGNATURE) {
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

	/*
	 * Create a version 6 {@link OnePassSignaturePacket}.
	 * <p>
	 * Version 6 packets are emitted using the new (OpenPGP) packet format, not the Legacy format:
	 * RFC 9580 sec. 4.2 says the Legacy packet format "SHOULD NOT be used to generate new data", and
	 * v6 artefacts are new data by definition. Emitting a v6 OPS packet with a Legacy header breaks
	 * interoperability with strict RFC 9580 consumers (PGPainless issue #33). This mirrors the v6
	 * {@link SignaturePacket} constructor, which likewise defaults to the new packet format. A caller
	 * that genuinely needs a Legacy header can still force it by encoding through a
	 * {@link BCPGOutputStream} opened with {@link PacketFormat#LEGACY}.
	 *
	 * @param sigType signature type
	 * @param hashAlgorithm hash algorithm tag
	 * @param keyAlgorithm public key algorithm tag
	 * @param salt random salt. The length of this array depends on the hash algorithm in use.
	 * @param fingerprint 32 octet fingerprint of the (v6) signing key
	 * @param isNested if false, there is another OPS packet after this one, which applies to the same data.
	 *                 it true, the corresponding signature is calculated also over succeeding additional OPS packets.
	 */
	public OnePassSignaturePacket(int sigType, int hashAlgorithm, int keyAlgorithm, byte[] salt, byte[] fingerprint, bool isNested) : base(IPacketTags.ONE_PASS_SIGNATURE, true) {
		this.version = Version6;
		this.sigType = sigType;
		this.hashAlgorithm = hashAlgorithm;
		this.keyAlgorithm = keyAlgorithm;
		this.salt = salt;
		this.fingerprint = fingerprint;
		this.isContaining = (isNested) ? 0 : 1;
		keyID = FingerprintUtilities.KeyIDFromV6Fingerprint(fingerprint);
	}

	/*
	 * Return the packet version.
	 * @return version
	 */
	public virtual int GetVersion() {
		return version;
	}

	/*
	 * Return the signature type.
	 * @return the signature type
	 */
	public virtual int SignatureType {
		get {
			return sigType;
		}
	}

	/*
	 * Return the ID of the public key encryption algorithm.
	 * @return public key algorithm tag
	 */
	public virtual global::Org.BouncyCastle.Bcpg.PublicKeyAlgorithmTag KeyAlgorithm {
		get {
			return (global::Org.BouncyCastle.Bcpg.PublicKeyAlgorithmTag)(keyAlgorithm);
		}
	}

	/*
	 * Return the algorithm ID of the hash algorithm.
	 * @return hash algorithm tag
	 */
	public virtual global::Org.BouncyCastle.Bcpg.HashAlgorithmTag HashAlgorithm {
		get {
			return (global::Org.BouncyCastle.Bcpg.HashAlgorithmTag)(hashAlgorithm);
		}
	}

	/*
	 * Return the key-id of the signing key.
	 * @return key id
	 */
	public virtual long KeyId {
		get {
			return keyID;
		}
	}

	/*
	 * Return the version 6 fingerprint of the issuer.
	 * Only for version 6 packets.
	 * @return 32 bytes issuer fingerprint
	 */
	public virtual byte[] GetFingerprint() {
		return Arrays.Clone(fingerprint);
	}

	/*
	 * Return the salt used in the signature.
	 * Only for version 6 packets.
	 * @return salt
	 */
	public virtual byte[] GetSalt() {
		return Arrays.Clone(salt);
	}

	/*
	 * Return true, if the signature contains any signatures that follow.
	 * A bracketing OPS is followed by additional OPS packets and is calculated over all the data between itself
	 * and its corresponding signature (it is an attestation for encapsulated signatures).
	 *
	 * @return true if encapsulating, false otherwise
	 */
	public virtual bool IsContaining() {
		return isContaining == 1;
	}

	/*
	 * Encode the contents of this packet into the given packet output stream.
	 *
	 * @param out OpenPGP packet output stream
	 */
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
		@out.WritePacket(HasNewPacketFormat, IPacketTags.ONE_PASS_SIGNATURE, bOut.ToByteArray());
	}
}
