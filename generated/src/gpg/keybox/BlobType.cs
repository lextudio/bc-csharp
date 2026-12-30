namespace Org.BouncyCastle.Gpg.Keybox;

using Org.BouncyCastle.Sharpen;

public partial class BlobType : Org.BouncyCastle.Sharpen.Enum {
	public static readonly BlobType EMPTY_BLOB = (BlobType)new BlobType(0).Init("EMPTY_BLOB", 0);

	public static readonly BlobType FIRST_BLOB = (BlobType)new BlobType(1).Init("FIRST_BLOB", 1);

	public static readonly BlobType OPEN_PGP_BLOB = (BlobType)new BlobType(2).Init("OPEN_PGP_BLOB", 2);

	public static readonly BlobType X509_BLOB = (BlobType)new BlobType(3).Init("X509_BLOB", 3);

	private static readonly BlobType[] values_ = { EMPTY_BLOB, FIRST_BLOB, OPEN_PGP_BLOB, X509_BLOB };

	public static BlobType[] Values() {
		return (BlobType[])values_.Clone();
	}

	public static BlobType ValueOf(string name) {
		return (BlobType)Org.BouncyCastle.Sharpen.Enum.ValueOf(typeof(BlobType), name);
	}

	private readonly int byteValue;

	internal BlobType(int byteValue) {
		this.byteValue = byteValue;
	}

	public static BlobType FromByte(int byteVal) {
		foreach (BlobType blobType in Values()) {
			if (blobType.byteValue == byteVal) {
				return blobType;
			}
		}
		throw new System.ArgumentException("Unknown blob type " + Integer.ToHexString(byteVal));
	}

	public virtual int GetByteValue() {
		return byteValue;
	}
}
