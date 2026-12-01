import { defineApp } from "convex/server";
import npm from "../src/component/convex.config";

const app = defineApp();
app.use(npm);
export default app;
