namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

/*
 * basic packet for an experimental packet.
 */
public partial class ExperimentalPacket : ContainedPacket, IPublicKeyAlgorithmTags {
	private byte[] contents;

	/*
	 *
	 * @param in
	 * @throws IOException
	 */
	internal ExperimentalPacket(int tag, BcpgInputStream @in) : this(tag, @in, false) {
	}

	/*
	 *
	 * @param in
	 * @throws IOException
	 */
	internal ExperimentalPacket(int tag, BcpgInputStream @in, bool newPacketFormat) : base(tag, newPacketFormat) {
		this.contents = @in.ReadAll();
	}

	/*
	 * @deprecated use getPacketTag();
	 */
	public virtual global::Org.BouncyCastle.Bcpg.PacketTag Tag {
		get {
			return (global::Org.BouncyCastle.Bcpg.PacketTag)(((int)PacketTag));
		}
	}

	public virtual byte[] GetContents() {
		return Arrays.Clone(contents);
	}

	public override void Encode(BcpgOutputStream @out) {
		@out.WritePacket(HasNewPacketFormat, ((int)PacketTag), contents);
	}
}
