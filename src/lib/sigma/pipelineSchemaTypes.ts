/** A constructor parameter of a pipeline building block. */
export interface PipelineParam {
  name: string;
  required: boolean;
  /** pySigma's type annotation, for display. */
  type: string;
  /** Allowed values, when the parameter is a Literal or a bool. */
  values?: (string | number | boolean)[];
}

export interface PipelineBlock {
  doc: string;
  params: PipelineParam[];
}

export interface PipelineSchema {
  pysigma: string;
  transformations: Record<string, PipelineBlock>;
  postprocessing: Record<string, PipelineBlock>;
  ruleConditions: Record<string, PipelineBlock>;
  detectionItemConditions: Record<string, PipelineBlock>;
  fieldNameConditions: Record<string, PipelineBlock>;
  finalizers: Record<string, PipelineBlock>;
}
