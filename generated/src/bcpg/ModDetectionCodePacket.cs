namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;

/*
 * basic packet for a modification detection code packet.
 */
public partial class ModDetectionCodePacket : ContainedPacket {
	private byte[] digest;

	internal ModDetectionCodePacket(BcpgInputStream @in) : this(@in, false) {
	}

	internal ModDetectionCodePacket(BcpgInputStream @in, bool newPacketFormat) : base(IPacketTags.MOD_DETECTION_CODE, newPacketFormat) {
		this.digest = new byte[20];
		@in.ReadFully(this.digest);
	}

	public ModDetectionCodePacket(byte[] digest) : base(IPacketTags.MOD_DETECTION_CODE) {
		this.digest = new byte[digest.Length];
		JavaSystem.Arraycopy(digest, 0, this.digest, 0, this.digest.Length);
	}

	public virtual byte[] GetDigest() {
		byte[] tmp = new byte[digest.Length];
		JavaSystem.Arraycopy(digest, 0, tmp, 0, tmp.Length);
		return tmp;
	}

	public override void Encode(BcpgOutputStream @out) {
		@out.WritePacket(HasNewPacketFormat, IPacketTags.MOD_DETECTION_CODE, digest);
	}
}
