namespace Org.BouncyCastle.Asn1.Cmc;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using Exceptions = Org.BouncyCastle.Utilities.Exceptions;
using IAsn1Choice = Org.BouncyCastle.Asn1.IAsn1Choice;

/// <summary>Other info implements the choice component of CMCStatusInfoV2.</summary>
/// <remarks>
/// OtherStatusInfo ::= CHOICE {
/// failInfo              CMCFailInfo,
/// pendInfo              PendInfo,
/// extendedFailInfo      ExtendedFailInfo
/// }
/// </remarks>
public partial class OtherStatusInfo : Asn1Encodable, IAsn1Choice {
	private readonly CmcFailInfo failInfo;

	private readonly PendInfo pendInfo;

	private readonly ExtendedFailInfo extendedFailInfo;

	public static OtherStatusInfo GetInstance(object obj) {
		if (obj is OtherStatusInfo) {
			return (OtherStatusInfo)obj;
		}
		if (obj is Asn1Encodable) {
			Asn1Encodable asn1Value = ((Asn1Encodable)obj).ToAsn1Object();
			if (asn1Value is DerInteger) {
				return new OtherStatusInfo(CmcFailInfo.GetInstance(asn1Value));
			}
			else if (asn1Value is Asn1Sequence) {
				if (((Asn1Sequence)asn1Value).GetObjectAt(0) is DerObjectIdentifier) {
					return new OtherStatusInfo(ExtendedFailInfo.GetInstance(asn1Value));
				}
				return new OtherStatusInfo(PendInfo.GetInstance(asn1Value));
			}
		}
		else if (obj is byte[]) {
			try {
				return GetInstance(Asn1Object.FromByteArray((byte[])obj));
			}
			catch (System.IO.IOException e) {
				throw Exceptions.IllegalArgumentException("parsing error", e);
			}
		}
		throw new System.ArgumentException("unknown object in getInstance(): " + obj.GetType().GetName());
	}

	internal OtherStatusInfo(CmcFailInfo failInfo) : this(failInfo, null, null) {
	}

	internal OtherStatusInfo(PendInfo pendInfo) : this(null, pendInfo, null) {
	}

	internal OtherStatusInfo(ExtendedFailInfo extendedFailInfo) : this(null, null, extendedFailInfo) {
	}

	private OtherStatusInfo(CmcFailInfo failInfo, PendInfo pendInfo, ExtendedFailInfo extendedFailInfo) {
		this.failInfo = failInfo;
		this.pendInfo = pendInfo;
		this.extendedFailInfo = extendedFailInfo;
	}

	public virtual bool IsPendingInfo {
		get {
			return pendInfo != null;
		}
	}

	public virtual bool IsFailInfo {
		get {
			return failInfo != null;
		}
	}

	public virtual bool IsExtendedFailInfo {
		get {
			return extendedFailInfo != null;
		}
	}

	public override Asn1Object ToAsn1Object() {
		if (pendInfo != null) {
			return pendInfo.ToAsn1Object();
		}
		else if (failInfo != null) {
			return failInfo.ToAsn1Object();
		}
		return extendedFailInfo.ToAsn1Object();
	}
}
