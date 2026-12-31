namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;
using Streams = Org.BouncyCastle.Utilities.IO.Streams;

public partial class PaddingPacket : ContainedPacket {
	private readonly byte[] padding;

	public PaddingPacket(BcpgInputStream @in) : this(@in, true) {
	}

	public PaddingPacket(BcpgInputStream @in, bool newPacketFormat) : base(IPacketTags.PADDING, newPacketFormat) {
		padding = Streams.ReadAll(@in);
	}

	public PaddingPacket(byte[] padding) : base(IPacketTags.PADDING, true) {
		this.padding = padding;
	}

	public PaddingPacket(int octetLen, SecureRandom random) : this(RandomBytes(octetLen, random)) {
	}

	private static byte[] RandomBytes(int octetCount, SecureRandom random) {
		if (octetCount <= 0) {
			throw new System.ArgumentException("Octet count MUST NOT be 0 nor negative.");
		}
		byte[] bytes = new byte[octetCount];
		random.NextBytes(bytes);
		return bytes;
	}

	public virtual byte[] Padding {
		get {
			return Arrays.Clone(padding);
		}
	}

	public override void Encode(BcpgOutputStream pOut) {
		pOut.WritePacket(HasNewPacketFormat, IPacketTags.PADDING, padding);
	}
}
