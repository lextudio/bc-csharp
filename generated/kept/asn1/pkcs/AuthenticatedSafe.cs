namespace Org.BouncyCastle.Asn1.Pkcs
{
    partial class AuthenticatedSafe
    {

        /// <summary>Return an <see cref="AuthenticatedSafe"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="AuthenticatedSafe"/>.</returns>
        public static AuthenticatedSafe GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new AuthenticatedSafe(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="AuthenticatedSafe"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="AuthenticatedSafe"/>.</returns>
        public static AuthenticatedSafe GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new AuthenticatedSafe(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
