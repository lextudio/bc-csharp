namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;

/// <summary>Basic type for a trust packet</summary>
public partial class TrustPacket : ContainedPacket {
	internal byte[] levelAndTrustAmount;

	public TrustPacket(BcpgInputStream @in) : this(@in, false) {
	}

	public TrustPacket(BcpgInputStream @in, bool newPacketFormat) : base(IPacketTags.Trust, newPacketFormat) {
		ByteArrayOutputStream bOut = new ByteArrayOutputStream();
		int ch;
		while ((ch = @in.Read()) >= 0) {
			bOut.Write(ch);
		}
		levelAndTrustAmount = bOut.ToByteArray();
	}

	public TrustPacket(int trustCode) : base(IPacketTags.Trust) {
		this.levelAndTrustAmount = new byte[1];
		this.levelAndTrustAmount[0] = (byte)trustCode;
	}

	public virtual byte[] LevelAndTrustAmount {
		get {
			return levelAndTrustAmount;
		}
	}

	public override void Encode(BcpgOutputStream @out) {
		@out.WritePacket(HasNewPacketFormat, IPacketTags.Trust, levelAndTrustAmount);
	}
}
