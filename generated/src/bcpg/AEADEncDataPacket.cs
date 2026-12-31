namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

/// <summary>
/// Packet representing non-standard, LibrePGP OCB (AEAD) encrypted data. At the moment this appears to exist in the following
/// expired draft only, but it's appearing despite this.
/// For standardized, interoperable OpenPGP AEAD encrypted data, see <see cref="SymmetricEncIntegrityPacket"/> of version
/// <see cref="SymmetricEncIntegrityPacket.Version2"/>.
/// </summary>
/// <seealso href="https://www.ietf.org/archive/id/draft-koch-librepgp-00.html#name-ocb-encrypted-data-packet-t"/>
public partial class AeadEncDataPacket : InputStreamPacket, IAeadAlgorithmTags, IBcpgHeaderObject {
	public const int Version1 = 1;

	private readonly byte version;

	private readonly byte algorithm;

	private readonly byte aeadAlgorithm;

	private readonly byte chunkSize;

	private readonly byte[] iv;

	public AeadEncDataPacket(BcpgInputStream @in) : this(@in, false) {
	}

	public AeadEncDataPacket(BcpgInputStream @in, bool newPacketFormat) : base(@in, IPacketTags.AeadEncData, newPacketFormat) {
		version = (byte)@in.Read();
		if (version != Version1) {
			throw new UnsupportedPacketVersionException("Unknown AEAD packet version: " + (sbyte)version);
		}
		algorithm = (byte)@in.Read();
		aeadAlgorithm = (byte)@in.Read();
		chunkSize = (byte)@in.Read();
		// RFC 9580 - 5.13.2
		if ((sbyte)chunkSize < 0 || (sbyte)chunkSize > 16) {
			throw new MalformedPacketException("chunkSize out of range");
		}
		try {
			int ivLen = AeadUtilities.GetIVLength((global::Org.BouncyCastle.Bcpg.AeadAlgorithmTag)((sbyte)aeadAlgorithm));
			iv = new byte[ivLen];
		}
		catch (System.ArgumentException e) {
			throw new MalformedPacketException("Unknown AEAD algorithm ID: " + (sbyte)aeadAlgorithm, e);
		}
		@in.ReadFully(iv);
	}

	public AeadEncDataPacket(global::Org.BouncyCastle.Bcpg.SymmetricKeyAlgorithmTag algorithm, global::Org.BouncyCastle.Bcpg.AeadAlgorithmTag aeadAlgorithm, int chunkSize, byte[] iv) : base(null, IPacketTags.AeadEncData) {
		int algorithm_ = ((int)algorithm);
		int aeadAlgorithm_ = ((int)aeadAlgorithm);
		// RFC 9580 - 5.13.2
		if (chunkSize < 0 || chunkSize > 16) {
			throw new System.ArgumentOutOfRangeException("chunkSize");
		}
		this.version = unchecked((byte)(Version1));
		this.algorithm = (byte)algorithm_;
		this.aeadAlgorithm = (byte)aeadAlgorithm_;
		this.chunkSize = (byte)chunkSize;
		this.iv = Arrays.Clone(iv);
	}

	public virtual byte Version {
		get {
			return version;
		}
	}

	/// <summary>Return the algorithm-id of the symmetric encryption algorithm used to encrypt the data.</summary>
	/// <returns>symmetric encryption algorithm</returns>
	public virtual SymmetricKeyAlgorithmTag Algorithm {
		get {
			return (SymmetricKeyAlgorithmTag)(algorithm);
		}
	}

	public virtual AeadAlgorithmTag AeadAlgorithm {
		get {
			return (AeadAlgorithmTag)(aeadAlgorithm);
		}
	}

	public virtual int ChunkSize {
		get {
			return (sbyte)chunkSize;
		}
	}

	public virtual byte[] IV {
		get {
			return iv;
		}
	}

	public virtual byte[] AAData {
		get {
			return CreateAAData((sbyte)Version, (sbyte)Algorithm, (sbyte)AeadAlgorithm, ChunkSize);
		}
	}

	public static byte[] CreateAAData(int version, int symAlgorithm, int aeadAlgorithm, int chunkSize) {
		byte[] aaData = new byte[5];
		aaData[0] = unchecked((byte)(0xC0 | IPacketTags.AeadEncData));
		aaData[1] = (byte)(version & 0xff);
		aaData[2] = (byte)(symAlgorithm & 0xff);
		aaData[3] = (byte)(aeadAlgorithm & 0xff);
		aaData[4] = (byte)(chunkSize & 0xff);
		return aaData;
	}

	public virtual int GetType() {
		return IPacketTags.AeadEncData;
	}

	public virtual void Encode(BcpgOutputStream pgOut) {
		pgOut.Write(1);
		// version
		pgOut.Write((sbyte)this.Algorithm);
		pgOut.Write((sbyte)this.AeadAlgorithm);
		pgOut.Write(this.ChunkSize);
		pgOut.Write(iv);
	}

	/// <remarks>Deprecated. use AEADUtils.getIVLength()</remarks>
	public static int GetIVLength(byte aeadAlgorithm) {
		return AeadUtilities.GetIVLength((global::Org.BouncyCastle.Bcpg.AeadAlgorithmTag)((sbyte)aeadAlgorithm));
	}
}
