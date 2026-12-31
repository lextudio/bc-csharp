namespace Org.BouncyCastle.Asn1.X509.Qualified;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using IAsn1Choice = Org.BouncyCastle.Asn1.IAsn1Choice;

/// <summary>The TypeOfBiometricData object.</summary>
/// <remarks>
/// <code>
/// TypeOfBiometricData ::= CHOICE {
///   predefinedBiometricType   PredefinedBiometricType,
///   biometricDataOid          OBJECT IDENTIFIER }
///
/// PredefinedBiometricType ::= INTEGER {
///   picture(0),handwritten-signature(1)}
///   (picture|handwritten-signature)
/// </code>
/// </remarks>
public partial class TypeOfBiometricData : Asn1Encodable, IAsn1Choice {
	public const int Picture = 0;

	public const int HandwrittenSignature = 1;

	internal Asn1Encodable obj;

	public static TypeOfBiometricData GetInstance(object obj) {
		if (obj == null || obj is TypeOfBiometricData) {
			return (TypeOfBiometricData)obj;
		}
		if (obj is DerInteger) {
			DerInteger predefinedBiometricTypeObj = DerInteger.GetInstance(obj);
			int predefinedBiometricType = predefinedBiometricTypeObj.IntValueExact;
			return new TypeOfBiometricData(predefinedBiometricType);
		}
		else if (obj is DerObjectIdentifier) {
			DerObjectIdentifier BiometricDataID = DerObjectIdentifier.GetInstance(obj);
			return new TypeOfBiometricData(BiometricDataID);
		}
		throw new System.ArgumentException("unknown object in getInstance");
	}

	public TypeOfBiometricData(int predefinedBiometricType) {
		if (predefinedBiometricType == Picture || predefinedBiometricType == HandwrittenSignature) {
			obj = DerInteger.ValueOf(predefinedBiometricType);
		}
		else {
			throw new System.ArgumentException("unknow PredefinedBiometricType : " + predefinedBiometricType);
		}
	}

	public TypeOfBiometricData(DerObjectIdentifier BiometricDataID) {
		obj = BiometricDataID;
	}

	public virtual bool IsPredefined {
		get {
			return obj is DerInteger;
		}
	}

	public virtual int PredefinedBiometricType {
		get {
			return ((DerInteger)obj).IntValueExact;
		}
	}

	public virtual DerObjectIdentifier BiometricDataOid {
		get {
			return (DerObjectIdentifier)obj;
		}
	}

	public override Asn1Object ToAsn1Object() {
		return obj.ToAsn1Object();
	}
}
