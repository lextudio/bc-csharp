namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;

/*
 * A generic compressed data object.
 */
public partial class CompressedDataPacket : InputStreamPacket {
	internal int algorithm;

	internal CompressedDataPacket(BcpgInputStream @in) : this(@in, false) {
	}

	internal CompressedDataPacket(BcpgInputStream @in, bool newPacketFormat) : base(@in, IPacketTags.COMPRESSED_DATA, newPacketFormat) {
		algorithm = @in.Read();
	}

	/*
	 * Gets the {@link CompressionAlgorithmTags compression algorithm} used for this packet.
	 *
	 * @return the compression algorithm tag value.
	 */
	public virtual global::Org.BouncyCastle.Bcpg.CompressionAlgorithmTag Algorithm {
		get {
			return (global::Org.BouncyCastle.Bcpg.CompressionAlgorithmTag)(algorithm);
		}
	}
}
