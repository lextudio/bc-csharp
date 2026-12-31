namespace Org.BouncyCastle.Gpg.Keybox;

using Org.BouncyCastle.Sharpen;

/// <summary>A PGP blob holds key material.</summary>
public partial class KeyBlob : Blob {
	private readonly int blobFlags;

	private readonly int keyNumber;

	private readonly List<KeyInformation> keyInformation;

	private readonly byte[] serialNumber;

	private readonly int numberOfUserIDs;

	private readonly List<UserID> userIds;

	private readonly int numberOfSignatures;

	private readonly List<long?> expirationTime;

	private readonly int assignedOwnerTrust;

	private readonly int allValidity;

	private readonly long recheckAfter;

	private readonly long newestTimestamp;

	private readonly long blobCreatedAt;

	private readonly byte[] keyBytes;

	private readonly byte[] reserveBytes;

	private readonly byte[] checksum;

	protected KeyBlob(int @base, long length, BlobType type, int version, int blobFlags, int keyNumber, List<KeyInformation> keyInformation, byte[] serialNumber, int numberOfUserIDs, List<UserID> userIds, int numberOfSignatures, List<long?> expirationTime, int assignedOwnerTrust, int allValidity, long recheckAfter, long newestTimestamp, long blobCreatedAt, byte[] keyBytes, byte[] reserveBytes, byte[] checksum) : base(@base, length, type, version) {
		this.blobFlags = blobFlags;
		this.keyNumber = keyNumber;
		this.keyInformation = keyInformation;
		this.serialNumber = serialNumber;
		this.numberOfUserIDs = numberOfUserIDs;
		this.userIds = userIds;
		this.numberOfSignatures = numberOfSignatures;
		this.expirationTime = expirationTime;
		this.assignedOwnerTrust = assignedOwnerTrust;
		this.allValidity = allValidity;
		this.recheckAfter = recheckAfter;
		this.newestTimestamp = newestTimestamp;
		this.blobCreatedAt = blobCreatedAt;
		this.keyBytes = keyBytes;
		this.reserveBytes = reserveBytes;
		this.checksum = checksum;
	}

	internal KeyBlob(int @base, long length, BlobType type, int version, KeyBlob.KeyBlobContent content) : this(@base, length, type, version, content.blobFlags, content.keyNumber, content.keyInformation, content.serialNumber, content.numberOfUserIDs, content.userIds, content.numberOfSignatures, content.expirationTime, content.assignedOwnerTrust, content.allValidity, content.recheckAfter, content.newestTimestamp, content.blobCreatedAt, content.keyBytes, content.reserveBytes, content.checksum) {
	}

	internal static void VerifyDigest(int @base, long length, KeyBoxByteBuffer buffer, IBlobVerifier blobVerifier) {
		byte[] blobData = buffer.RangeOf(@base, (int)(@base + length - 20));
		byte[] blobDigest = buffer.RangeOf((int)(@base + length - 20), (int)(@base + length));
		if (!blobVerifier.IsMatched(blobData, blobDigest)) {
			throw new System.IO.IOException("Blob with base offset of " + @base + " has incorrect digest.");
		}
	}

	internal sealed partial class KeyBlobContent {
		internal readonly int blobFlags;

		internal readonly int keyNumber;

		internal readonly List<KeyInformation> keyInformation;

		internal readonly byte[] serialNumber;

		internal readonly int numberOfUserIDs;

		internal readonly List<UserID> userIds;

		internal readonly int numberOfSignatures;

		internal readonly List<long?> expirationTime;

		internal readonly int assignedOwnerTrust;

		internal readonly int allValidity;

		internal readonly long recheckAfter;

		internal readonly long newestTimestamp;

		internal readonly long blobCreatedAt;

		internal readonly byte[] keyBytes;

		internal readonly byte[] reserveBytes;

		internal readonly byte[] checksum;

		internal KeyBlobContent(int blobFlags, int keyNumber, List<KeyInformation> keyInformation, byte[] serialNumber, int numberOfUserIDs, List<UserID> userIds, int numberOfSignatures, List<long?> expirationTime, int assignedOwnerTrust, int allValidity, long recheckAfter, long newestTimestamp, long blobCreatedAt, byte[] keyBytes, byte[] reserveBytes, byte[] checksum) {
			this.blobFlags = blobFlags;
			this.keyNumber = keyNumber;
			this.keyInformation = keyInformation;
			this.serialNumber = serialNumber;
			this.numberOfUserIDs = numberOfUserIDs;
			this.userIds = userIds;
			this.numberOfSignatures = numberOfSignatures;
			this.expirationTime = expirationTime;
			this.assignedOwnerTrust = assignedOwnerTrust;
			this.allValidity = allValidity;
			this.recheckAfter = recheckAfter;
			this.newestTimestamp = newestTimestamp;
			this.blobCreatedAt = blobCreatedAt;
			this.keyBytes = keyBytes;
			this.reserveBytes = reserveBytes;
			this.checksum = checksum;
		}

		internal static KeyBlob.KeyBlobContent Parse(int @base, long length, KeyBoxByteBuffer buffer, IBlobVerifier blobVerifier) {
			KeyBlob.VerifyDigest(@base, length, buffer, blobVerifier);
			int blobFlags = buffer.U16();
			long keyBlockOffset = buffer.U32();
			long keyBlockLength = buffer.U32();
			int keyNumber = buffer.U16();
			int keyInformationStructureSize = buffer.U16();
			List<KeyInformation> keyInformation = new ArrayList<KeyInformation>();
			for (int t = keyNumber - 1; t >= 0; t--) {
				keyInformation.Add(global::Org.BouncyCastle.Gpg.Keybox.KeyInformation.GetInstance(buffer, keyInformationStructureSize, @base));
			}
			int sizeOfSerialNumber = buffer.U16();
			byte[] serialNumber = buffer.BN(sizeOfSerialNumber);
			int numberOfUserIDs = buffer.U16();
			buffer.U16();
			List<UserID> userIds = new ArrayList<UserID>();
			long totalUserIdLength = 0;
			for (int t = numberOfUserIDs - 1; t >= 0; t--) {
				UserID userID = UserID.GetInstance(buffer, @base);
				// Bound the cumulative user-ID data by the blob length: each entry copies an
				// attacker-controlled slice of the blob, so an inflated user-ID count with each entry
				// pointing at (almost) the whole blob would otherwise retain ~bufferSize^2 bytes.
				totalUserIdLength += userID.LengthOfUserId;
				if (totalUserIdLength > length) {
					throw new System.InvalidOperationException("userID data exceeds blob length");
				}
				userIds.Add(userID);
			}
			int numberOfSignatures = buffer.U16();
			buffer.U16();
			List<long?> signatureExpirationTime = new ArrayList<long?>();
			for (int t = numberOfSignatures - 1; t >= 0; t--) {
				signatureExpirationTime.Add(buffer.U32());
			}
			int assignedOwnerTrust = buffer.U8();
			int allValidity = buffer.U8();
			buffer.U16();
			long recheckAfter = buffer.U32();
			long newestTimestamp = buffer.U32();
			long blobCreatedAt = buffer.U32();
			long sizeOfReservedSpace = buffer.U32();
			if (sizeOfReservedSpace > buffer.Remaining()) {
				throw new System.InvalidOperationException("sizeOfReservedSpace exceeds content remaining in buffer");
			}
			byte[] reserveData = buffer.BN((int)sizeOfReservedSpace);
			byte[] keyData = buffer.RangeOf((int)(@base + keyBlockOffset), (int)(@base + keyBlockOffset + keyBlockLength));
			int dataSize = (int)(length - (buffer.Position() - @base) - 20);
			buffer.BN(dataSize);
			byte[] checksum = buffer.RangeOf((int)(@base + length - 20), (int)(@base + length));
			buffer.Consume(checksum.Length);
			return new KeyBlob.KeyBlobContent(blobFlags, keyNumber, keyInformation, serialNumber, numberOfUserIDs, userIds, numberOfSignatures, signatureExpirationTime, assignedOwnerTrust, allValidity, recheckAfter, newestTimestamp, blobCreatedAt, keyData, reserveData, checksum);
		}
	}

	public virtual int BlobFlags {
		get {
			return blobFlags;
		}
	}

	public virtual int KeyNumber {
		get {
			return keyNumber;
		}
	}

	public virtual List<KeyInformation> KeyInformation {
		get {
			return keyInformation;
		}
	}

	public virtual byte[] SerialNumber {
		get {
			return serialNumber;
		}
	}

	public virtual int NumberOfUserIDs {
		get {
			return numberOfUserIDs;
		}
	}

	public virtual List<UserID> UserIds {
		get {
			return userIds;
		}
	}

	public virtual int NumberOfSignatures {
		get {
			return numberOfSignatures;
		}
	}

	public virtual List<long?> ExpirationTime {
		get {
			return expirationTime;
		}
	}

	public virtual int AssignedOwnerTrust {
		get {
			return assignedOwnerTrust;
		}
	}

	public virtual int AllValidity {
		get {
			return allValidity;
		}
	}

	public virtual long RecheckAfter {
		get {
			return recheckAfter;
		}
	}

	public virtual long NewestTimestamp {
		get {
			return newestTimestamp;
		}
	}

	public virtual long BlobCreatedAt {
		get {
			return blobCreatedAt;
		}
	}

	public virtual byte[] KeyBytes {
		get {
			return keyBytes;
		}
	}

	public virtual byte[] ReserveBytes {
		get {
			return reserveBytes;
		}
	}

	public virtual byte[] Checksum {
		get {
			return checksum;
		}
	}
}
