namespace Org.BouncyCastle.Asn1.Cmp
{
    partial class GenMsgContent
    {

        /// <summary>Return an <see cref="GenMsgContent"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="GenMsgContent"/>.</returns>
        public static GenMsgContent GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new GenMsgContent(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="GenMsgContent"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="GenMsgContent"/>.</returns>
        public static GenMsgContent GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new GenMsgContent(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
