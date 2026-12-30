namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using EmbeddedSignature = Org.BouncyCastle.Bcpg.Sig.EmbeddedSignature;
using Exportable = Org.BouncyCastle.Bcpg.Sig.Exportable;
using Features = Org.BouncyCastle.Bcpg.Sig.Features;
using IntendedRecipientFingerprint = Org.BouncyCastle.Bcpg.Sig.IntendedRecipientFingerprint;
using IssuerFingerprint = Org.BouncyCastle.Bcpg.Sig.IssuerFingerprint;
using IssuerKeyId = Org.BouncyCastle.Bcpg.Sig.IssuerKeyId;
using KeyExpirationTime = Org.BouncyCastle.Bcpg.Sig.KeyExpirationTime;
using KeyFlags = Org.BouncyCastle.Bcpg.Sig.KeyFlags;
using LibrePgpPreferredEncryptionModes = Org.BouncyCastle.Bcpg.Sig.LibrePgpPreferredEncryptionModes;
using NotationData = Org.BouncyCastle.Bcpg.Sig.NotationData;
using PolicyUri = Org.BouncyCastle.Bcpg.Sig.PolicyUri;
using PreferredAeadCiphersuites = Org.BouncyCastle.Bcpg.Sig.PreferredAeadCiphersuites;
using PreferredAlgorithms = Org.BouncyCastle.Bcpg.Sig.PreferredAlgorithms;
using PreferredKeyServer = Org.BouncyCastle.Bcpg.Sig.PreferredKeyServer;
using PrimaryUserId = Org.BouncyCastle.Bcpg.Sig.PrimaryUserId;
using RegularExpression = Org.BouncyCastle.Bcpg.Sig.RegularExpression;
using Revocable = Org.BouncyCastle.Bcpg.Sig.Revocable;
using SignatureCreationTime = Org.BouncyCastle.Bcpg.Sig.SignatureCreationTime;
using SignatureExpirationTime = Org.BouncyCastle.Bcpg.Sig.SignatureExpirationTime;
using SignatureTarget = Org.BouncyCastle.Bcpg.Sig.SignatureTarget;
using SignerUserId = Org.BouncyCastle.Bcpg.Sig.SignerUserId;
using Streams = Org.BouncyCastle.Utilities.IO.Streams;
using TrustSignature = Org.BouncyCastle.Bcpg.Sig.TrustSignature;

/*
 * reader for signature sub-packets
 */
public partial class SignatureSubpacketInputStream : InputStream, ISignatureSubpacketTags {
	private readonly InputStream @in;

	private readonly int limit;

	public SignatureSubpacketInputStream(InputStream @in) : this(@in, StreamUtilities.FindLimit(@in)) {
	}

	public SignatureSubpacketInputStream(InputStream @in, int limit) {
		this.@in = @in;
		this.limit = limit;
	}

	public override int Available() {
		return @in.Available();
	}

	public override int Read() {
		return @in.Read();
	}

	public virtual SignatureSubpacket ReadPacket() {
		bool[] flags = new bool[3];
		int bodyLen = StreamUtilities.ReadBodyLen(this, flags);
		if (flags[StreamUtilities.flag_eof]) {
			return null;
		}
		else if (flags[StreamUtilities.flag_partial]) {
			throw new System.IO.IOException("unexpected length header");
		}
		bool isLongLength = flags[StreamUtilities.flag_isLongLength];
		int tag = @in.Read();
		if (tag < 0) {
			throw new System.IO.EndOfStreamException("unexpected EOF reading signature sub packet");
		}
		// see below about miscoding... we'll try not to panic about anything under 2K.
		if (bodyLen <= 0 || (bodyLen > limit && bodyLen > 2048)) {
			throw new System.IO.EndOfStreamException("out of range data found in signature sub packet");
		}
		// Absolute cap on the up-front allocation, mirroring UserAttributeSubpacketInputStream and the
		// enclosing SignaturePacket area check: the limit-based guard above degrades when limit reports
		// Integer.MAX_VALUE (a non-seekable stream), so bound the declared length here regardless.
		if (bodyLen > SignaturePacket.MAX_SUBPACKET_LEN) {
			throw new System.IO.EndOfStreamException("signature sub packet length (" + bodyLen + ") exceeds max limit (" + SignaturePacket.MAX_SUBPACKET_LEN + ")");
		}
		byte[] data = new byte[bodyLen - 1];
		//
		// this may seem a bit strange but it turns out some applications miscode the length
		// in fixed length fields, so we check the length we do get, only throwing an exception if
		// we really cannot continue
		//
		int bytesRead = Streams.ReadFully(@in, data);
		bool isCritical = ((tag & 0x80) != 0);
		int type = tag & 0x7f;
		if (bytesRead != data.Length) {
			switch (type) {
			case ISignatureSubpacketTags.CREATION_TIME:
				data = CheckData(data, 4, bytesRead, "Signature Creation Time");
				break;
			case ISignatureSubpacketTags.ISSUER_KEY_ID:
				data = CheckData(data, 8, bytesRead, "Issuer");
				break;
			case ISignatureSubpacketTags.KEY_EXPIRE_TIME:
				data = CheckData(data, 4, bytesRead, "Signature Key Expiration Time");
				break;
			case ISignatureSubpacketTags.EXPIRE_TIME:
				data = CheckData(data, 4, bytesRead, "Signature Expiration Time");
				break;
			default:
				throw new System.IO.EndOfStreamException("truncated subpacket data.");
			}
		}
		try {
			switch (type) {
			case ISignatureSubpacketTags.CREATION_TIME:
				return new SignatureCreationTime(isCritical, isLongLength, data);
			case ISignatureSubpacketTags.EMBEDDED_SIGNATURE:
				return new EmbeddedSignature(isCritical, isLongLength, data);
			case ISignatureSubpacketTags.KEY_EXPIRE_TIME:
				return new KeyExpirationTime(isCritical, isLongLength, data);
			case ISignatureSubpacketTags.EXPIRE_TIME:
				return new SignatureExpirationTime(isCritical, isLongLength, data);
			case ISignatureSubpacketTags.REVOCABLE:
				return new Revocable(isCritical, isLongLength, data);
			case ISignatureSubpacketTags.EXPORTABLE:
				return new Exportable(isCritical, isLongLength, data);
			case ISignatureSubpacketTags.FEATURES:
				return new Features(isCritical, isLongLength, data);
			case ISignatureSubpacketTags.ISSUER_KEY_ID:
				return new IssuerKeyId(isCritical, isLongLength, data);
			case ISignatureSubpacketTags.TRUST_SIG:
				return new TrustSignature(isCritical, isLongLength, data);
			case ISignatureSubpacketTags.PREFERRED_COMP_ALGS:
			case ISignatureSubpacketTags.PREFERRED_HASH_ALGS:
			case ISignatureSubpacketTags.PREFERRED_SYM_ALGS:
				return new PreferredAlgorithms((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(type), isCritical, isLongLength, data);
			case ISignatureSubpacketTags.LIBREPGP_PREFERRED_ENCRYPTION_MODES:
				return new LibrePgpPreferredEncryptionModes(isCritical, isLongLength, data);
			case ISignatureSubpacketTags.PREFERRED_AEAD_ALGORITHMS:
				return new PreferredAeadCiphersuites(isCritical, isLongLength, data);
			case ISignatureSubpacketTags.PREFERRED_KEY_SERV:
				return new PreferredKeyServer(isCritical, isLongLength, data);
			case ISignatureSubpacketTags.KEY_FLAGS:
				return new KeyFlags(isCritical, isLongLength, data);
			case ISignatureSubpacketTags.POLICY_URL:
				return new PolicyUri(isCritical, isLongLength, data);
			case ISignatureSubpacketTags.PRIMARY_USER_ID:
				return new PrimaryUserId(isCritical, isLongLength, data);
			case ISignatureSubpacketTags.SIGNER_USER_ID:
				return new SignerUserId(isCritical, isLongLength, data);
			case ISignatureSubpacketTags.NOTATION_DATA:
				return new NotationData(isCritical, isLongLength, data);
			case ISignatureSubpacketTags.REG_EXP:
				return new RegularExpression(isCritical, isLongLength, data);
			case ISignatureSubpacketTags.REVOCATION_REASON:
				return new RevocationReason(isCritical, isLongLength, data);
			case ISignatureSubpacketTags.REVOCATION_KEY:
				return new RevocationKey(isCritical, isLongLength, data);
			case ISignatureSubpacketTags.SIGNATURE_TARGET:
				return new SignatureTarget(isCritical, isLongLength, data);
			case ISignatureSubpacketTags.ISSUER_FINGERPRINT:
				return new IssuerFingerprint(isCritical, isLongLength, data);
			case ISignatureSubpacketTags.INTENDED_RECIPIENT_FINGERPRINT:
				return new IntendedRecipientFingerprint(isCritical, isLongLength, data);
			}
		}
		catch (System.ArgumentException e) {
			throw new MalformedPacketException("Malformed signature subpacket.", e);
		}
		return new SignatureSubpacket((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(type), isCritical, isLongLength, data);
	}

	private byte[] CheckData(byte[] data, int expected, int bytesRead, string name) {
		if (bytesRead != expected) {
			throw new System.IO.EndOfStreamException("truncated " + name + " subpacket data.");
		}
		return Arrays.CopyOfRange(data, 0, expected);
	}
}
