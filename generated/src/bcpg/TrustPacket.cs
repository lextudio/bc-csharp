namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;

/*
 * Basic type for a trust packet
 */
public partial class TrustPacket : ContainedPacket {
	internal byte[] levelAndTrustAmount;

	public TrustPacket(BcpgInputStream @in) : this(@in, false) {
	}

	public TrustPacket(BcpgInputStream @in, bool newPacketFormat) : base(IPacketTags.TRUST, newPacketFormat) {
		ByteArrayOutputStream bOut = new ByteArrayOutputStream();
		int ch;
		while ((ch = @in.Read()) >= 0) {
			bOut.Write(ch);
		}
		levelAndTrustAmount = bOut.ToByteArray();
	}

	public TrustPacket(int trustCode) : base(IPacketTags.TRUST) {
		this.levelAndTrustAmount = new byte[1];
		this.levelAndTrustAmount[0] = (byte)trustCode;
	}

	public virtual byte[] GetLevelAndTrustAmount() {
		return levelAndTrustAmount;
	}

	public override void Encode(BcpgOutputStream @out) {
		@out.WritePacket(HasNewPacketFormat, IPacketTags.TRUST, levelAndTrustAmount);
	}
}
