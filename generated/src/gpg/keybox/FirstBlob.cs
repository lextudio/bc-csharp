namespace Org.BouncyCastle.Gpg.Keybox;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Hex = Org.BouncyCastle.Utilities.Encoders.Hex;

/// <summary>First blob contains meta data about the KeyBox.</summary>
public partial class FirstBlob : Blob {
	private readonly int headerFlags;

	private readonly long fileCreatedAt;

	private readonly long lastMaintenanceRun;

	private FirstBlob(int @base, long length, BlobType type, int version, int headerFlags, long fileCreatedAt, long lastMaintenanceRun) : base(@base, length, type, version) {
		this.headerFlags = headerFlags;
		this.fileCreatedAt = fileCreatedAt;
		this.lastMaintenanceRun = lastMaintenanceRun;
	}

	internal static FirstBlob ParseContent(int @base, long length, BlobType type, int version, KeyBoxByteBuffer buffer) {
		int headerFlags = buffer.U16();
		byte[] magic = buffer.BN(4);
		if (!Arrays.AreEqual(magic, Blob.magicBytes)) {
			// -DM Hex.toHexString
			// -DM Hex.toHexString
			throw new System.IO.IOException("Incorrect magic expecting " + Hex.ToHexString(Blob.magicBytes) + " but got " + Hex.ToHexString(magic));
		}
		buffer.U32();
		// RFU = Reserved for Future Use
		long fileCreatedAt = buffer.U32();
		long lastMaintenanceRun = buffer.U32();
		buffer.U32();
		// RFU
		buffer.U32();
		// RFU
		return new FirstBlob(@base, length, type, version, headerFlags, fileCreatedAt, lastMaintenanceRun);
	}

	public virtual int HeaderFlags {
		get {
			return headerFlags;
		}
	}

	public virtual long FileCreatedAt {
		get {
			return fileCreatedAt;
		}
	}

	public virtual long LastMaintenanceRun {
		get {
			return lastMaintenanceRun;
		}
	}
}
