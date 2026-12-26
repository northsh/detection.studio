export type FileType = "sigma" | "correlation" | "filter" | "pipeline" | "test" | "vm";

export interface FileItem {
  id: string;
  name: string;
  content: string;
  type: FileType;
  active?: boolean;
  /** A filter or pipeline that is kept but not applied */
  off?: boolean;
  /** Folder workspaces: where the file is, from the folder's root. Missing until its first save. */
  path?: string;
  /** Folder workspaces: the text on disk when it was last read or written */
  saved?: string;
}

export type Sigma = {
  logsource: {
    category: string;
    product: string;
    service: string;
  };
  detection: {
    condition: {
      selection: string;
      condition: string;
    };
  };
  id: string;
};
