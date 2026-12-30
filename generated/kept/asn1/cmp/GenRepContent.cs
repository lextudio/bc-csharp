namespace Org.BouncyCastle.Asn1.Cmp
{
    partial class GenRepContent
    {

        /// <summary>Return an <see cref="GenRepContent"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="GenRepContent"/>.</returns>
        public static GenRepContent GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new GenRepContent(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="GenRepContent"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="GenRepContent"/>.</returns>
        public static GenRepContent GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new GenRepContent(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
