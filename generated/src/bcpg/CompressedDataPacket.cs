namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;

/// <summary>A generic compressed data object.</summary>
public partial class CompressedDataPacket : InputStreamPacket {
	internal int algorithm;

	internal CompressedDataPacket(BcpgInputStream @in) : this(@in, false) {
	}

	internal CompressedDataPacket(BcpgInputStream @in, bool newPacketFormat) : base(@in, IPacketTags.CompressedData, newPacketFormat) {
		algorithm = @in.Read();
	}

	/// <summary>
	/// Gets the <see cref="ICompressionAlgorithmTags">compression algorithm</see> used for this packet.
	/// </summary>
	/// <returns>the compression algorithm tag value.</returns>
	public virtual global::Org.BouncyCastle.Bcpg.CompressionAlgorithmTag Algorithm {
		get {
			return (global::Org.BouncyCastle.Bcpg.CompressionAlgorithmTag)(algorithm);
		}
	}
}
