namespace Org.BouncyCastle.Asn1.Cmp
{
    partial class PopoDecKeyRespContent
    {

        /// <summary>Return an <see cref="PopoDecKeyRespContent"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="PopoDecKeyRespContent"/>.</returns>
        public static PopoDecKeyRespContent GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new PopoDecKeyRespContent(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="PopoDecKeyRespContent"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="PopoDecKeyRespContent"/>.</returns>
        public static PopoDecKeyRespContent GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new PopoDecKeyRespContent(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));

        /// <summary>Return the integers as an array.</summary>
        /// <returns>A new array holding the integers.</returns>
        public virtual DerInteger[] ToIntegerArray() => content.MapElements(DerInteger.GetInstance);
    }
}
