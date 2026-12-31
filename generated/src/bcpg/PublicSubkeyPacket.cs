namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;

/// <summary>basic packet for a PGP public key</summary>
public partial class PublicSubkeyPacket : PublicKeyPacket {
	internal PublicSubkeyPacket(BcpgInputStream @in) : this(@in, false) {
	}

	internal PublicSubkeyPacket(BcpgInputStream @in, bool newPacketFormat) : base(IPacketTags.PublicSubkey, @in, newPacketFormat) {
	}

	/// <summary>Construct version 4 public sub-key packet.</summary>
	/// <remarks>Deprecated. use versioned <see cref="PublicSubkeyPacket"/> instead</remarks>
	public PublicSubkeyPacket(global::Org.BouncyCastle.Bcpg.PublicKeyAlgorithmTag algorithm, System.DateTime time, IBcpgKey key) : this(PublicKeyPacket.Version4, ((int)algorithm), Org.BouncyCastle.Sharpen.NetTypes.ToDate(time), key) {
		int algorithm_ = ((int)algorithm);
		Date time_ = Org.BouncyCastle.Sharpen.NetTypes.ToDate(time);
	}

	/// <summary>Construct a public sub-key packet.</summary>
	public PublicSubkeyPacket(int version, int algorithm, Date time, IBcpgKey key) : base(IPacketTags.PublicSubkey, version, algorithm, time, key) {
	}
}
