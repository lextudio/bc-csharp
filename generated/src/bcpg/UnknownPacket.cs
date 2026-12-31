namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

public partial class UnknownPacket : ContainedPacket {
	private readonly byte[] contents;

	public UnknownPacket(global::Org.BouncyCastle.Bcpg.PacketTag tag, BcpgInputStream @in) : this((global::Org.BouncyCastle.Bcpg.PacketTag)(((int)tag)), @in, false) {
		int tag_ = ((int)tag);
	}

	public UnknownPacket(global::Org.BouncyCastle.Bcpg.PacketTag tag, BcpgInputStream @in, bool newPacketFormat) : base(((int)tag), newPacketFormat) {
		int tag_ = ((int)tag);
		this.contents = @in.ReadAll();
	}

	public virtual byte[] Contents {
		get {
			return Arrays.Clone(contents);
		}
	}

	public override void Encode(BcpgOutputStream @out) {
		@out.WritePacket(HasNewPacketFormat, ((int)PacketTag), contents);
	}
}
