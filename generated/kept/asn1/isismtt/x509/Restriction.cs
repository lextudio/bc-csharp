using Org.BouncyCastle.Asn1.X500;

namespace Org.BouncyCastle.Asn1.IsisMtt.X509
{
    partial class Restriction
    {

        /// <summary>Return an <see cref="Restriction"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="Restriction"/>.</returns>
        public static Restriction GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new Restriction(DirectoryString.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="Restriction"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="Restriction"/>.</returns>
        public static Restriction GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new Restriction(DirectoryString.GetTagged(taggedObject, declaredExplicit));

        /// <summary>Gets the restriction string.</summary>
        public virtual DirectoryString RestrictionString => restriction;
    }
}
