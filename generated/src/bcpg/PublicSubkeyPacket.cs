namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;

/*
 * basic packet for a PGP public key
 */
public partial class PublicSubkeyPacket : PublicKeyPacket {
	internal PublicSubkeyPacket(BcpgInputStream @in) : this(@in, false) {
	}

	internal PublicSubkeyPacket(BcpgInputStream @in, bool newPacketFormat) : base(IPacketTags.PUBLIC_SUBKEY, @in, newPacketFormat) {
	}

	/*
	 * Construct version 4 public sub-key packet.
	 *
	 * @param algorithm
	 * @param time
	 * @param key
	 * @deprecated use versioned {@link #PublicSubkeyPacket(int, int, Date, BCPGKey)} instead
	 */
	public PublicSubkeyPacket(global::Org.BouncyCastle.Bcpg.PublicKeyAlgorithmTag algorithm, System.DateTime time, IBcpgKey key) : this(PublicKeyPacket.Version4, ((int)algorithm), Org.BouncyCastle.Sharpen.NetTypes.ToDate(time), key) {
		int algorithm_ = ((int)algorithm);
		Date time_ = Org.BouncyCastle.Sharpen.NetTypes.ToDate(time);
	}

	/*
	 * Construct a public sub-key packet.
	 *
	 * @param version
	 * @param algorithm
	 * @param time
	 * @param key
	 */
	public PublicSubkeyPacket(int version, int algorithm, Date time, IBcpgKey key) : base(IPacketTags.PUBLIC_SUBKEY, version, algorithm, time, key) {
	}
}
