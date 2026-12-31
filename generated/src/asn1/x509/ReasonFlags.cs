namespace Org.BouncyCastle.Asn1.X509;

using Org.BouncyCastle.Sharpen;
using DerBitString = Org.BouncyCastle.Asn1.DerBitString;

/// <summary>The ReasonFlags object.</summary>
/// <remarks>
/// <code>
/// ReasonFlags ::= BIT STRING {
///      unused                  (0),
///      keyCompromise           (1),
///      cACompromise            (2),
///      affiliationChanged      (3),
///      superseded              (4),
///      cessationOfOperation    (5),
///      certificateHold         (6),
///      privilegeWithdrawn      (7),
///      aACompromise            (8) }
/// </code>
/// </remarks>
public partial class ReasonFlags : DerBitString {
	/// <remarks>Deprecated. use lower case version</remarks>
	public const int UNUSED = (1 << 7);

	/// <remarks>Deprecated. use lower case version</remarks>
	public const int KEY_COMPROMISE = (1 << 6);

	/// <remarks>Deprecated. use lower case version</remarks>
	public const int CaCompromise = (1 << 5);

	/// <remarks>Deprecated. use lower case version</remarks>
	public const int AFFILIATION_CHANGED = (1 << 4);

	/// <remarks>Deprecated. use lower case version</remarks>
	public const int SUPERSEDED = (1 << 3);

	/// <remarks>Deprecated. use lower case version</remarks>
	public const int CESSATION_OF_OPERATION = (1 << 2);

	/// <remarks>Deprecated. use lower case version</remarks>
	public const int CERTIFICATE_HOLD = (1 << 1);

	/// <remarks>Deprecated. use lower case version</remarks>
	public const int PRIVILEGE_WITHDRAWN = (1 << 0);

	/// <remarks>Deprecated. use lower case version</remarks>
	public const int AaCompromise = (1 << 15);

	public const int Unused = (1 << 7);

	public const int KeyCompromise = (1 << 6);

	public const int CACompromise = (1 << 5);

	public const int AffiliationChanged = (1 << 4);

	public const int Superseded = (1 << 3);

	public const int CessationOfOperation = (1 << 2);

	public const int CertificateHold = (1 << 1);

	public const int PrivilegeWithdrawn = (1 << 0);

	public const int AACompromise = (1 << 15);

	/// <param name="reasons">
	/// - the bitwise OR of the Key Reason flags giving the
	/// allowed uses for the key.
	/// </param>
	public ReasonFlags(int reasons) : base(reasons) {
	}

	public ReasonFlags(DerBitString reasons) : base(reasons.Bytes, reasons.PadBits) {
	}
}
