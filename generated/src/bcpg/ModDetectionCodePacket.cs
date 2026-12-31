namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;

/// <summary>basic packet for a modification detection code packet.</summary>
public partial class ModDetectionCodePacket : ContainedPacket {
	private byte[] digest;

	internal ModDetectionCodePacket(BcpgInputStream @in) : this(@in, false) {
	}

	internal ModDetectionCodePacket(BcpgInputStream @in, bool newPacketFormat) : base(IPacketTags.ModDetectionCode, newPacketFormat) {
		this.digest = new byte[20];
		@in.ReadFully(this.digest);
	}

	public ModDetectionCodePacket(byte[] digest) : base(IPacketTags.ModDetectionCode) {
		this.digest = new byte[digest.Length];
		JavaSystem.Arraycopy(digest, 0, this.digest, 0, this.digest.Length);
	}

	public virtual byte[] Digest {
		get {
			byte[] tmp = new byte[digest.Length];
			JavaSystem.Arraycopy(digest, 0, tmp, 0, tmp.Length);
			return tmp;
		}
	}

	public override void Encode(BcpgOutputStream @out) {
		@out.WritePacket(HasNewPacketFormat, IPacketTags.ModDetectionCode, digest);
	}
}
