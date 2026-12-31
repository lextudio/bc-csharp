namespace Org.BouncyCastle.Asn1.BC;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/// <summary>
/// <code>
/// ObjectStore ::= SEQUENCE {
///     CHOICE {
///          encryptedObjectStoreData EncryptedObjectStoreData,
///          objectStoreData ObjectStoreData
///     }
///     integrityCheck ObjectStoreIntegrityCheck
/// }
/// </code>
/// </summary>
public partial class ObjectStore : Asn1Encodable {
	private readonly Asn1Encodable storeData;

	private readonly ObjectStoreIntegrityCheck integrityCheck;

	public ObjectStore(ObjectStoreData objectStoreData, ObjectStoreIntegrityCheck integrityCheck) {
		this.storeData = objectStoreData;
		this.integrityCheck = integrityCheck;
	}

	public ObjectStore(EncryptedObjectStoreData encryptedObjectStoreData, ObjectStoreIntegrityCheck integrityCheck) {
		this.storeData = encryptedObjectStoreData;
		this.integrityCheck = integrityCheck;
	}

	private ObjectStore(Asn1Sequence seq) {
		if (seq.Count != 2) {
			throw new System.ArgumentException("malformed sequence");
		}
		Asn1Encodable sData = seq.GetObjectAt(0);
		if (sData is EncryptedObjectStoreData) {
			this.storeData = sData;
		}
		else if (sData is ObjectStoreData) {
			this.storeData = sData;
		}
		else {
			Asn1Sequence seqData = Asn1Sequence.GetInstance(sData);
			if (seqData.Count == 2) {
				this.storeData = EncryptedObjectStoreData.GetInstance(seqData);
			}
			else {
				this.storeData = ObjectStoreData.GetInstance(seqData);
			}
		}
		this.integrityCheck = ObjectStoreIntegrityCheck.GetInstance(seq.GetObjectAt(1));
	}

	public static ObjectStore GetInstance(object o) {
		if (o is ObjectStore) {
			return (ObjectStore)o;
		}
		else if (o != null) {
			return new ObjectStore(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	public virtual ObjectStoreIntegrityCheck IntegrityCheck {
		get {
			return integrityCheck;
		}
	}

	public virtual Asn1Encodable StoreData {
		get {
			return storeData;
		}
	}

	public override Asn1Object ToAsn1Object() {
		return new DerSequence(storeData, integrityCheck);
	}
}
