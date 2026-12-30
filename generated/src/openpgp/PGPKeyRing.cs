namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;
using BcpgInputStream = Org.BouncyCastle.Bcpg.BcpgInputStream;
using IPacketTags = Org.BouncyCastle.Bcpg.IPacketTags;
using IUserDataPacket = Org.BouncyCastle.Bcpg.IUserDataPacket;
using KeyIdentifier = Org.BouncyCastle.Bcpg.KeyIdentifier;
using Packet = Org.BouncyCastle.Bcpg.Packet;
using PacketFormat = Org.BouncyCastle.Bcpg.PacketFormat;
using SignaturePacket = Org.BouncyCastle.Bcpg.SignaturePacket;
using TrustPacket = Org.BouncyCastle.Bcpg.TrustPacket;
using UnsupportedPacketVersionException = Org.BouncyCastle.Bcpg.UnsupportedPacketVersionException;
using UserAttributePacket = Org.BouncyCastle.Bcpg.UserAttributePacket;
using UserIdPacket = Org.BouncyCastle.Bcpg.UserIdPacket;

/*
 * Parent class for PGP public and secret key rings.
 */
public abstract partial class PgpKeyRing {
	private static readonly Logger LOG = Logger.GetLogger((typeof(PgpKeyRing)).GetName());

	internal PgpKeyRing() {
	}

	internal static TrustPacket ReadOptionalTrustPacket(BcpgInputStream pIn) {
		int tag = pIn.SkipMarkerAndPaddingPackets();
		return tag == IPacketTags.TRUST ? (TrustPacket)pIn.ReadPacket() : null;
	}

	internal static List<PgpSignature> ReadSignaturesAndTrust(BcpgInputStream pIn) {
		List<PgpSignature> sigList = new ArrayList<PgpSignature>();
		while (pIn.SkipMarkerAndPaddingPackets() == IPacketTags.SIGNATURE) {
			try {
				SignaturePacket signaturePacket = (SignaturePacket)pIn.ReadPacket();
				TrustPacket trustPacket = ReadOptionalTrustPacket(pIn);
				sigList.Add(new PgpSignature(signaturePacket, trustPacket));
			}
			catch (UnsupportedPacketVersionException e) {
				// skip unsupported signatures
				if (LOG.IsLoggable(Level.FINE)) {
					LOG.Fine("skipping unknown signature: " + e.Message);
				}
			}
		}
		return sigList;
	}

	internal static void ReadUserIDs(BcpgInputStream pIn, List<IUserDataPacket> ids, List<TrustPacket> idTrusts, List<List<PgpSignature>> idSigs) {
		while (IsUserTag(pIn.SkipMarkerAndPaddingPackets())) {
			Packet obj = pIn.ReadPacket();
			if (obj is UserIdPacket) {
				UserIdPacket id = (UserIdPacket)obj;
				ids.Add(id);
			}
			else {
				UserAttributePacket user = (UserAttributePacket)obj;
				ids.Add(new PgpUserAttributeSubpacketVector(user.GetSubpackets()));
			}
			idTrusts.Add(ReadOptionalTrustPacket(pIn));
			idSigs.Add(ReadSignaturesAndTrust(pIn));
		}
	}

	/*
	 * Return the {@link KeyIdentifier} of this key rings primary key.
	 *
	 * @return primary key identifier
	 */
	public virtual KeyIdentifier GetKeyIdentifier() {
		return GetPublicKey().GetKeyIdentifier();
	}

	/*
	 * Return the first public key in the ring.  In the case of a {@link PGPSecretKeyRing}
	 * this is also the public key of the master key pair.
	 *
	 * @return PGPPublicKey
	 */
	public abstract PgpPublicKey GetPublicKey();

	/*
	 * Return an iterator containing all the public keys.
	 *
	 * @return Iterator
	 */
	public abstract System.Collections.Generic.IEnumerable<global::Org.BouncyCastle.Bcpg.OpenPgp.PgpPublicKey> GetPublicKeys();

	/*
	 * Return the public key referred to by the passed in keyID if it
	 * is present.
	 *
	 * @param keyID the full keyID of the key of interest.
	 * @return PGPPublicKey with matching keyID.
	 */
	public abstract PgpPublicKey GetPublicKey(long keyID);

	/*
	 * Return the public key with the passed in fingerprint if it
	 * is present.
	 *
	 * @param fingerprint the full fingerprint of the key of interest.
	 * @return PGPPublicKey with the matching fingerprint.
	 */
	public abstract PgpPublicKey GetPublicKey(byte[] fingerprint);

	public abstract PgpPublicKey GetPublicKey(KeyIdentifier identifier);

	public abstract Iterator<PgpPublicKey> GetPublicKeys(KeyIdentifier identifier);

	/*
	 * Return an iterator containing all the public keys carrying signatures issued from key keyID.
	 *
	 * @return an iterator (possibly empty) of the public keys associated with keyID.
	 */
	public abstract System.Collections.Generic.IEnumerable<global::Org.BouncyCastle.Bcpg.OpenPgp.PgpPublicKey> GetKeysWithSignaturesBy(long keyID);

	public abstract Iterator<PgpPublicKey> GetKeysWithSignaturesBy(KeyIdentifier identifier);

	/*
	 * Return the number of keys in the key ring.
	 *
	 * @return number of keys (master key + subkey).
	 */
	public abstract int Count { get; }

	public abstract void Encode(System.IO.Stream outStream);

	public abstract byte[] GetEncoded();

	public abstract byte[] GetEncoded(PacketFormat format);

	private static bool IsUserTag(int tag) {
		switch (tag) {
		case IPacketTags.USER_ATTRIBUTE:
		case IPacketTags.USER_ID:
			return true;
		default:
			return false;
		}
	}
}
