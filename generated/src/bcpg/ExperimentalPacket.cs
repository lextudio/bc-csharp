namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

/// <summary>basic packet for an experimental packet.</summary>
public partial class ExperimentalPacket : ContainedPacket, IPublicKeyAlgorithmTags {
	private byte[] contents;

	/// <remarks>Throws <c>IOException</c></remarks>
	internal ExperimentalPacket(int tag, BcpgInputStream @in) : this(tag, @in, false) {
	}

	/// <remarks>Throws <c>IOException</c></remarks>
	internal ExperimentalPacket(int tag, BcpgInputStream @in, bool newPacketFormat) : base(tag, newPacketFormat) {
		this.contents = @in.ReadAll();
	}

	/// <remarks>Deprecated. use getPacketTag();</remarks>
	public virtual global::Org.BouncyCastle.Bcpg.PacketTag Tag {
		get {
			return (global::Org.BouncyCastle.Bcpg.PacketTag)(((int)PacketTag));
		}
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
