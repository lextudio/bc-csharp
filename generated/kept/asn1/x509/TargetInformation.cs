namespace Org.BouncyCastle.Asn1.X509
{
    partial class TargetInformation
    {

        /// <summary>Return an <see cref="TargetInformation"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="TargetInformation"/>.</returns>
        public static TargetInformation GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new TargetInformation(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="TargetInformation"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="TargetInformation"/>.</returns>
        public static TargetInformation GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new TargetInformation(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
