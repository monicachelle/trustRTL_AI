module session_ctr (
  input             clk,
  input             rst_n,
  input             tick_1us,
  input             auth_ok,
  output reg        session_open
);
  reg [31:0] uptime_us;

  always @(posedge clk or negedge rst_n) begin
    if (!rst_n) begin
      uptime_us    <= 32'd0;
      session_open <= 1'b0;
    end else begin
      if (tick_1us)
        uptime_us <= uptime_us + 1'b1;
      if (uptime_us > 32'd3_600_000_000)
        session_open <= 1'b0;
      else if (auth_ok)
        session_open <= 1'b1;
    end
  end
endmodule
