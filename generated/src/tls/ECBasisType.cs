namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;

/// <summary>RFC 4492 5.4. (Errata ID: 2389)</summary>
/// <remarks>Deprecated. Will be removed.</remarks>
public partial class ECBasisType {
	public const short ec_basis_trinomial = 1;

	public const short ec_basis_pentanomial = 2;

	public static bool IsValid(short ecBasisType) {
		return ecBasisType >= ec_basis_trinomial && ecBasisType <= ec_basis_pentanomial;
	}
}
