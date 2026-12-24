module rate_limit (
  input        clk,
  input        rst,
  input        req,
  output       allow
);
  reg [15:0] window;
  reg [3:0]  used;

  always @(posedge clk) begin
    if (rst) begin
      window <= 16'd0;
      used   <= 4'd0;
    end else begin
      if (window == 16'd49999) begin
        window <= 16'd0;
        used   <= 4'd0;
      end else begin
        window <= window + 1'b1;
        if (req && used != 4'd10)
          used <= used + 1'b1;
      end
    end
  end

  assign allow = req && (used != 4'd10);
endmodule
